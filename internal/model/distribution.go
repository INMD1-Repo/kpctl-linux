// Package identities for official AMD64 distribution kernels.
package model

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

type DistributionKernel struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
	Arch    string `json:"arch"`
	ABI     string `json:"abi"`
	Version string `json:"version"`
	BuildID string `json:"build_id"`
}

var profiles = map[string][2]*regexp.Regexp{
	"debian12": {regexp.MustCompile(`^6\.1\.0-[0-9]+-amd64$`), regexp.MustCompile(`^6\.1\.[0-9]+-[0-9]+([+~]deb12u[0-9]+)?$`)},
	"debian13": {regexp.MustCompile(`^6\.12\.[0-9]+\+deb13(\.[0-9]+)?-amd64$`), regexp.MustCompile(`^6\.12\.[0-9]+-[0-9]+([+~]deb13u[0-9]+)?$`)},
}
var buildID = regexp.MustCompile(`^[a-f0-9]{40}$`)

func SupportsDistributionABI(distro, release, arch, abi string) bool {
	p, ok := profiles[distro+release]
	return ok && distro == "debian" && (arch == "x86_64" || arch == "amd64") && p[0].MatchString(abi)
}

// DistributionForABI 는 uname -r 값이 지원하는 Debian 기본 AMD64 커널이면 배포판과 주 릴리스를 돌려줍니다.
func DistributionForABI(abi string) (distro, release string) {
	for _, name := range []string{"debian12", "debian13"} {
		if profiles[name][0].MatchString(abi) {
			d := strings.TrimRight(name, "0123456789")
			return d, name[len(d):]
		}
	}
	return "", ""
}

// Include kernels with package-style architecture suffixes so unsupported ABIs are rejected during preflight.
var nativeKernelNames = []*regexp.Regexp{
	regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9]+|\+deb[0-9]+(\.[0-9]+)?)-([a-z0-9]+-)*(amd64|arm64|686|686-pae|armmp|armmp-lpae|marvell|rpi|powerpc64le|ppc64el|s390x|loong64|riscv64|mips64r2el|mips32r2el|octeon|4kc-malta|5kc-malta)$`),
	regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9][0-9A-Za-z_.-]*\.(x86_64|aarch64|ppc64le|s390x)(\+[a-z0-9_]+)?$`),
}

// IsDistributionKernelName 은 Ubuntu 가 아닌 배포판(Debian 등)의 uname -r 모양인지 봅니다.
// 지원 프로필 밖의 커널(예: Debian arm64)도 참입니다. Ubuntu 빌더 대상이 아님을 판정하는 데 씁니다.
func IsDistributionKernelName(kernel string) bool {
	for _, re := range nativeKernelNames {
		if re.MatchString(kernel) {
			return true
		}
	}
	return false
}

const (
	KernelFamilyUnknown      = ""
	KernelFamilyUbuntu       = "ubuntu"
	KernelFamilyDistribution = "distribution"
)

// Backports and local package versions can have a nonstandard ABI prefix.
var nativeArchSuffix = regexp.MustCompile(`(-(amd64|arm64|i386|686|686-pae|armmp|armmp-lpae|ppc64el|s390x|riscv64|loong64)|\.(x86_64|aarch64|ppc64le|s390x)(\+[a-z0-9_]+)?)$`)

var ubuntuKernelName = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// KernelFamily classifies both uname releases and controller track keys.
// Debian architecture suffixes can also match the Ubuntu flavour pattern.
func KernelFamily(key string) string {
	switch {
	case strings.HasPrefix(key, "native__"), IsDistributionKernelName(key), nativeArchSuffix.MatchString(key):
		return KernelFamilyDistribution
	case ubuntuKernelName.MatchString(key):
		return KernelFamilyUbuntu
	default:
		return KernelFamilyUnknown
	}
}

func IsUbuntuKernelKey(k string) bool       { return KernelFamily(k) == KernelFamilyUbuntu }
func IsDistributionKernelKey(k string) bool { return KernelFamily(k) == KernelFamilyDistribution }

func (k DistributionKernel) Track() string {
	p, ok := profiles[k.Distro+k.Release]
	if !ok || k.Distro != "debian" || k.Arch != "amd64" || !buildID.MatchString(k.BuildID) || !p[0].MatchString(k.ABI) {
		return ""
	}
	if !p[1].MatchString(k.Version) || k.Release == "13" && strings.SplitN(k.ABI, "+", 2)[0] != strings.SplitN(k.Version, "-", 2)[0] {
		return ""
	}
	track := strings.Join([]string{"native", k.Distro, k.Release, k.Arch, k.ABI, strings.ReplaceAll(k.Version, "~", "_t"), k.BuildID}, "__")
	if len(track) > 200 {
		return ""
	}
	return track
}

func DistributionTrack(track string) (DistributionKernel, bool) {
	f := strings.Split(track, "__")
	if len(f) != 7 || f[0] != "native" {
		return DistributionKernel{}, false
	}
	k := DistributionKernel{f[1], f[2], f[3], f[4], strings.ReplaceAll(f[5], "_t", "~"), f[6]}
	return k, k.Track() == track
}

const TrixieBlocked = "Debian 13 stock 6.12는 식별·공식 소스 조사 전용입니다. IBT 활성, CONFIG_KLP_BUILD 없음: trixie-security의 정식 linux-image-amd64 업데이트를 설치하고 계획된 재부팅 후 실행 커널을 확인하세요."

func (k *DistributionKernel) BuildBlock() string {
	if k != nil && k.Distro == "debian" && k.Release == "13" {
		return TrixieBlocked
	}
	return ""
}

func (s HostStatus) ManagementBlock() string {
	reason := s.Distribution.BuildBlock()
	if s.Distribution == nil {
		reason = KernelBuildBlock(s.Kernel)
	}
	if s.IdentityError != "" {
		return strings.TrimSpace(s.IdentityError + " " + reason)
	}
	if reason != "" {
		return reason
	}
	if s.TrackKey() == "" {
		return "배포판 커널 패키지·실행 build ID 확인 필요"
	}
	return ""
}

// KernelBuildBlock also rejects ambiguous uname-only native job keys.
func KernelBuildBlock(key string) string {
	if k, ok := DistributionTrack(key); ok {
		return k.BuildBlock()
	}
	if profiles["debian13"][0].MatchString(key) {
		return TrixieBlocked
	}
	if IsDistributionKernelKey(key) {
		return "정식 패키지 버전과 실행 build ID가 포함된 전체 배포판 트랙이 필요합니다"
	}
	return ""
}

// TrackKey retains historical Ubuntu keys. Old clients cannot address a native track.
func (s HostStatus) TrackKey() string {
	if s.IdentityError != "" {
		return ""
	}
	if s.Distribution != nil {
		if s.Distribution.ABI != s.Kernel {
			return ""
		}
		return s.Distribution.Track()
	}
	if IsDistributionKernelKey(s.Kernel) {
		return ""
	}
	// Older Ubuntu agents may lack a version signature, but a known GA ABI
	// remains identifiable. A custom uname alone cannot establish the OS.
	if LTSForKernel(s.Kernel) == nil && SignatureVersion(s.KernelSignature) == "" {
		return ""
	}
	return s.Kernel
}

// DistributionProof is a receipt from the authenticated release-specific builder.
// PackageSHA256 identifies the signed image package; SourceSHA256 identifies its
// archive-verified DSC. Package signatures are checked before extraction.
type DistributionProof struct {
	Track         string `json:"track"`
	Revision      string `json:"revision"`
	SourceSHA256  string `json:"source_sha256"`
	PackageSHA256 string `json:"package_sha256"`
	Signer        string `json:"signer"`
}

var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var releaseSigners = map[string][]string{
	"debian12": {"05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0", "B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8", "4D64FEC119C2029067D6E791F8D2585B8783D481"},
	"debian13": {"5E04A1E3223A19A20706E20F9904613D4CCE68C6", "04B54C3CDCA79751B16BC6B5225629DF75B188BD", "41587F7DB8C774BCCF131416762F67A0B2C39DE4"},
}

func (p *DistributionProof) Valid(track string) bool {
	k, ok := DistributionTrack(track)
	if p == nil || !ok || p.Track != track || !buildID.MatchString(p.Revision) || !sha256Hex.MatchString(p.SourceSHA256) || !sha256Hex.MatchString(p.PackageSHA256) {
		return false
	}
	for _, f := range releaseSigners[k.Distro+k.Release] {
		if p.Signer == f {
			return true
		}
	}
	return false
}

func NativeModuleName(track string, version int) string {
	h := sha256.Sum256([]byte(track))
	return fmt.Sprintf("kpctl_%x_v%d", h[:12], version)
}

// FixedRelease identifies the signed source of a reviewed file delta.
// The target module runs on the earlier kernel identified by the job's track.
type FixedRelease struct {
	ABI           string `json:"abi"`
	Version       string `json:"version"`
	Revision      string `json:"revision"`
	SourceSHA256  string `json:"source_sha256"`
	PackageSHA256 string `json:"package_sha256"`
	Signer        string `json:"signer"`
}

func (f *FixedRelease) ValidFor(base DistributionKernel, commit string) bool {
	if f == nil || f.Revision != commit || f.Version == base.Version {
		return false
	}
	base.ABI, base.Version = f.ABI, f.Version
	key := base.Track()
	proof := DistributionProof{Track: key, Revision: f.Revision, SourceSHA256: f.SourceSHA256, PackageSHA256: f.PackageSHA256, Signer: f.Signer}
	return key != "" && proof.Valid(key)
}

// DistroLabel 은 /etc/os-release 의 ID 를 표시용 이름으로 바꿉니다. 모르는 값은 그대로, 빈 값은 "알 수 없는 OS".
func DistroLabel(id string) string {
	switch id {
	case "ubuntu":
		return "Ubuntu"
	case "debian":
		return "Debian"
	case "", "unknown":
		return "알 수 없는 OS"
	}
	return id
}

// NativeBuilderRelease 는 Debian 네이티브 빌더를 설치할 수 있는 배포판·주 릴리스인지 봅니다.
// 빌더는 대상과 같은 배포판·릴리스에서만 빌드합니다 (kpctl-native-builder.py 의 native_environment).
// Debian 13 은 기본 커널의 IBT 제약으로 빌드할 수 없어 이유를 돌려줍니다 (TrixieBlocked).
func NativeBuilderRelease(distro, release string) (ok bool, reason string) {
	switch distro + release {
	case "debian12":
		return true, ""
	case "debian13":
		return false, TrixieBlocked
	}
	return false, fmt.Sprintf("%s %s 는 네이티브 빌더 지원 릴리스가 아닙니다 (Debian 12 AMD64)", DistroLabel(distro), release)
}

// NativeBuilderNeedsKpatch 는 그 릴리스가 고정 kpatch(kpctl-kpatch-fixes.sh)를 빌드해야 하는지 봅니다.
func NativeBuilderNeedsKpatch(distro, release string) bool {
	return distro+release == "debian12"
}

type DistributionCandidateProof struct {
	Title       string            `json:"title,omitempty"`
	CVEs        []string          `json:"cves"`
	Base        DistributionProof `json:"base"`
	Fixed       FixedRelease      `json:"fixed"`
	Paths       []string          `json:"paths"`
	SHA256      string            `json:"sha256"`
	CandidateID string            `json:"candidate_id"`
	Parent      string            `json:"parent_candidate"`
}

type ReviewedCandidate struct {
	Pin      DistributionCandidateProof  `json:"pin"`
	Previous *DistributionCandidateProof `json:"previous,omitempty"`
}
