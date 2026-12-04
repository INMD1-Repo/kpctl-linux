// 이 파일: 대상 커널 이름과 등록된 호스트로 배포판에 맞는 빌드 대상을 고릅니다.
package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"kpctl/internal/model"
	"kpctl/internal/remote"
)

// nativeBuilderHint 는 빌드할 수 없는 배포판 커널을 받았을 때의 안내입니다.
const nativeBuilderHint = "Debian 커널은 대상과 같은 배포판·릴리스의 전용 VM 에 kpctl install-builder 로 네이티브 빌더를 설치해 빌드합니다. " +
	"지원: Debian 12 AMD64 (docs/operations/distribution-kernels.md)"

// nativeKernelProblem 은 네이티브 빌더로도 빌드할 수 없는 배포판 커널이면 이유를 돌려줍니다.
// Ubuntu 모양이거나 빌드할 수 있는 Debian 12 커널이면 "".
func nativeKernelProblem(k string) string {
	if kernelArgFamily(k) != model.KernelFamilyDistribution {
		return ""
	}
	d, r := model.DistributionForABI(k)
	if d == "" {
		return fmt.Sprintf("%s 는 지원하지 않는 배포판 커널입니다 (Debian 12·13 AMD64 지원 프로필에 없음)", k)
	}
	if ok, reason := model.NativeBuilderRelease(d, r); !ok {
		return fmt.Sprintf("%s 는 %s %s 커널이라 빌드할 수 없습니다: %s", k, model.DistroLabel(d), r, reason)
	}
	return ""
}

// registeredNativeKernels 는 컨트롤러 등록 호스트 중 식별이 끝난(track 이 있는) 빌드 가능한 Debian 커널입니다 (track 순, 중복 제거).
func registeredNativeKernels(st *model.StatusResponse) []model.DistributionKernel {
	seen := map[string]bool{}
	var out []model.DistributionKernel
	for _, h := range st.Hosts {
		d := h.Status.Distribution
		if d == nil || h.Status.TrackKey() == "" || seen[h.Status.TrackKey()] {
			continue
		}
		if ok, _ := model.NativeBuilderRelease(d.Distro, d.Release); !ok {
			continue
		}
		seen[h.Status.TrackKey()] = true
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Track() < out[j].Track() })
	return out
}

// nativeTargetsFor 는 네이티브 빌더 호스트(distro, release) 하나의 대상 커널입니다.
// 커널을 지정했으면 그중 같은 릴리스의 것만, 아니면 같은 릴리스의 등록 호스트 커널 전부입니다.
// 등록 호스트와 ABI 가 같은 커널은 그 track(빌드 ID 포함)을 붙여, 원격 prepare 영수증과 정확히 대조하게 합니다.
// 같은 ABI 의 track 이 여럿이면(패키지 재빌드) 모두 대상으로 넣습니다.
func nativeTargetsFor(kernels []string, registered []model.DistributionKernel, distro, release string) []remote.NativeTarget {
	var out []remote.NativeTarget
	add := func(abi string) {
		matched := false
		for _, k := range registered {
			if k.ABI == abi && k.Distro == distro && k.Release == release {
				out = append(out, remote.NativeTarget{ABI: abi, Track: k.Track()})
				matched = true
			}
		}
		if !matched {
			out = append(out, remote.NativeTarget{ABI: abi})
		}
	}
	if len(kernels) > 0 {
		for _, k := range kernels {
			if d, r := model.DistributionForABI(k); d == distro && r == release {
				add(k)
			}
		}
		return out
	}
	var abis []string
	for _, k := range registered {
		if k.Distro == distro && k.Release == release {
			abis = append(abis, k.ABI)
		}
	}
	for _, abi := range unique(abis) {
		add(abi)
	}
	return out
}

// kernelFlavor 는 커널 이름(uname -r)으로 그 커널을 빌드할 빌더 묶음 종류를 고릅니다.
// 지원하는 커널의 빌더 묶음을 선택합니다.
// 커널 이름이 아니면 "".
func kernelFlavor(k string) string {
	if d, _ := model.DistributionForABI(k); d != "" {
		return d
	}
	if model.IsUbuntuKernelKey(k) {
		return remote.FlavorUbuntu
	}
	return ""
}

// kernelsByFlavor 는 대상 커널을 빌더 종류별로 나눕니다 (종류 순서는 remote.BuilderFlavors).
func kernelsByFlavor(kernels []string) map[string][]string {
	out := map[string][]string{}
	for _, k := range kernels {
		f := kernelFlavor(k)
		out[f] = append(out[f], k)
	}
	return out
}

// flavorSummary 는 "Ubuntu 빌더: 6.8.0-136-generic" 처럼 커널 이름으로 고른 빌더 안내입니다.
func flavorSummary(kernels []string) string {
	by := kernelsByFlavor(kernels)
	var parts []string
	for _, f := range remote.BuilderFlavors {
		if len(by[f]) > 0 {
			parts = append(parts, fmt.Sprintf("%s 빌더 %s", model.DistroLabel(f), strings.Join(by[f], " ")))
		}
	}
	return strings.Join(parts, " · ")
}

// flavorMismatch 는 지정한 커널이 모두 이 호스트와 다른 배포판 빌더용일 때의 문제 설명입니다. 하나라도 같은 종류면 "".
func flavorMismatch(kernels []string, flavor, osLabel string) string {
	if len(kernels) == 0 || len(kernelsByFlavor(kernels)[flavor]) > 0 {
		return ""
	}
	return fmt.Sprintf("지정한 커널은 %s 용인데 이 호스트는 %s 입니다. 빌더는 대상 커널과 같은 배포판에 설치합니다 (커널에 맞는 빌드 서버를 지정하세요)",
		flavorSummary(kernels), osLabel)
}

// 아키텍처로 끝나는 호스트 이름을 커널로 오인하지 않도록 릴리스 접두사를 확인합니다.
var kernelReleasePrefix = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9]|\+)`)

func kernelArgFamily(arg string) string {
	if !strings.HasPrefix(arg, "native__") && !kernelReleasePrefix.MatchString(arg) {
		return model.KernelFamilyUnknown
	}
	return model.KernelFamily(arg)
}

// isKernelArg 는 위치 인자가 호스트가 아니라 커널 이름(uname -r)인지 봅니다. Debian 모양도 커널로 봅니다.
func isKernelArg(a string) bool {
	return kernelArgFamily(a) != model.KernelFamilyUnknown
}

// kernelsForSeries 는 커널 목록에서 codename 시리즈의 것만 고릅니다. GA generic 이 아닌 Ubuntu 커널(시리즈 판정 불가)은
// 그대로 두고, Debian 커널은 Ubuntu 빌더 대상이 아니므로 뺍니다.
func kernelsForSeries(kernels []string, codename string) []string {
	var out []string
	for _, k := range kernels {
		if model.IsDistributionKernelKey(k) {
			continue
		}
		if lts := model.LTSForKernel(k); lts == nil || lts.Codename == codename {
			out = append(out, k)
		}
	}
	return out
}

// kernelShape 는 안내문에 쓸 그 시리즈 GA generic 커널 이름 모양입니다. 예: jammy → "5.15.0-번호-generic".
func kernelShape(codename string) string {
	if lts := model.LTSByCodename(codename); lts != nil {
		return lts.Kernel + "-번호-generic"
	}
	return "X.Y.Z-번호-generic"
}

// exampleKernels 는 셸에 그대로 붙여 넣을 수 있는 시리즈별 커널 예입니다 (사용법의 예와 같은 값).
var exampleKernels = map[string]string{"jammy": "5.15.0-160-generic", "noble": "6.8.0-136-generic"}

// exampleKernel 은 안내문에 쓸 그 시리즈의 커널 이름 예입니다. 예가 없는 시리즈면 noble 예.
func exampleKernel(codename string) string {
	if k, ok := exampleKernels[codename]; ok {
		return k
	}
	return exampleKernels["noble"]
}

// registeredKernels 는 컨트롤러에 등록된 호스트들이 실행 중인 커널 목록입니다 (정렬, 중복 제거).
func registeredKernels(st *model.StatusResponse) []string {
	var out []string
	for _, h := range st.Hosts {
		if h.Status.Kernel != "" && model.LTSForKernel(h.Status.Kernel) != nil {
			out = append(out, h.Status.Kernel)
		}
	}
	out = unique(out)
	sort.Strings(out)
	return out
}
