// 이 파일: 재부팅 목표를 식별하고 승인된 커널과 부팅 항목을 검증합니다.
package model

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var gaRelease = regexp.MustCompile(`^(5\.15\.0|6\.8\.0|7\.0\.0)-([0-9]+)-generic$`)
var digest256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// NewerGAKernel은 같은 GA 시리즈에서 대상 ABI가 현재 ABI보다 높은지 확인합니다.
func NewerGAKernel(current, target string) bool {
	a, b := gaRelease.FindStringSubmatch(current), gaRelease.FindStringSubmatch(target)
	if a == nil || b == nil || a[1] != b[1] {
		return false
	}
	ai, e1 := strconv.Atoi(a[2])
	bi, e2 := strconv.Atoi(b[2])
	return e1 == nil && e2 == nil && bi > ai
}

// BootTargetID는 승인할 부팅 항목과 파일 해시를 하나의 대상 ID로 묶습니다.
func BootTargetID(t BootTarget) string {
	fields := []string{t.Kernel, t.PackageVersion, t.Entry, t.FallbackEntry, t.ImageSHA256, t.InitrdSHA256, t.ConfigSHA256, t.GrubSHA256}
	if t.Track != "" {
		fields = append(fields, t.Track, t.EntrySHA256, t.FallbackSHA256)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(fields, "\n"))))
}

var abiDigits = regexp.MustCompile(`[0-9]+`)

// NewerNativeABI는 지원하는 같은 Debian 릴리스 안에서 ABI의 숫자 부분을 비교합니다.
func NewerNativeABI(current, target string) bool {
	d, r := DistributionForABI(current)
	td, tr := DistributionForABI(target)
	if d == "" || d != td || r != tr || d == "debian" && r == "13" {
		return false
	}
	numeric := func(a, b string) int {
		return slices.CompareFunc(abiDigits.FindAllString(a, -1), abiDigits.FindAllString(b, -1), func(x, y string) int {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return cmp.Compare(len(x), len(y))
			}
			return strings.Compare(x, y)
		})
	}
	return numeric(target, current) > 0
}

// MatchesBoot는 재부팅 후 보고된 커널이 승인된 패키지 또는 배포 트랙에 해당하는지 확인합니다.
func (t BootTarget) MatchesBoot(s HostStatus) bool {
	if s.IdentityError != "" || s.Kernel != t.Kernel {
		return false
	}
	if t.Track != "" {
		return s.Distribution != nil && s.TrackKey() == t.Track
	}
	return s.Distribution == nil && SignatureVersion(s.KernelSignature) == t.PackageVersion
}

// ValidBootTarget은 대상 ID와 파일 해시, 커널 버전 및 GRUB 항목을 확인합니다.
func ValidBootTarget(current string, t *BootTarget) bool {
	if t == nil || t.ID != BootTargetID(*t) {
		return false
	}
	for _, h := range []string{t.ImageSHA256, t.InitrdSHA256, t.ConfigSHA256, t.GrubSHA256} {
		if !digest256.MatchString(h) {
			return false
		}
	}
	if t.Track != "" {
		k, ok := DistributionTrack(t.Track)
		if !ok || k.Version != t.PackageVersion || k.ABI != t.Kernel || !NewerNativeABI(current, k.ABI) {
			return false
		}
	} else if !NewerGAKernel(current, t.Kernel) || !strings.HasPrefix(t.PackageVersion, KernelABI(t.Kernel)+".") {
		return false
	}
	return t.EntrySHA256 == "" && t.FallbackSHA256 == "" && regexp.MustCompile(`^gnulinux-advanced-[a-fA-F0-9-]+>gnulinux-`+regexp.QuoteMeta(t.Kernel)+`-advanced-[a-fA-F0-9-]+$`).MatchString(t.Entry) && regexp.MustCompile(`^gnulinux-advanced-[a-fA-F0-9-]+>gnulinux-`+regexp.QuoteMeta(current)+`-advanced-[a-fA-F0-9-]+$`).MatchString(t.FallbackEntry)
}
