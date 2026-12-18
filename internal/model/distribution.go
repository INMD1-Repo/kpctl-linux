// 이 파일: 배포판 커널의 트랙과 빌드 가능 여부 및 검토 증거를 정의합니다.
package model

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// DistributionKernel은 배포판 커널을 공식 패키지 버전과 실행 중인 빌드 ID로 식별합니다.
type DistributionKernel struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
	Arch    string `json:"arch"`
	ABI     string `json:"abi"`
	Version string `json:"version"`
	BuildID string `json:"build_id"`
}

// NativeTrackPrefix 는 네이티브(배포판) 배포 트랙 키의 앞부분입니다.
// 예: native__debian__12__amd64__6.1.0-28-amd64__6.1.119-1__<build id>
const NativeTrackPrefix = "native__"

// IsNativeTrack 은 이름이 네이티브 트랙 키 모양으로 시작하는지 봅니다.
// 앞부분만 보므로, 키 전체가 올바른지는 DistributionTrack 으로 확인하세요.
func IsNativeTrack(name string) bool { return strings.HasPrefix(name, NativeTrackPrefix) }

// maxTrackLen 은 트랙 키의 최대 길이입니다 (파일 이름으로도 쓰이기 때문).
const maxTrackLen = 200

// releaseProfile 은 지원하는 Debian 릴리스 하나의 커널 이름 규칙입니다.
type releaseProfile struct {
	abi     *regexp.Regexp // uname -r 모양 (예: 6.1.0-28-amd64)
	version *regexp.Regexp // 패키지 버전 모양 (예: 6.1.119-1, 6.1.119-1+deb12u1)
}

// profiles 의 키는 배포판+주 릴리스입니다 (예: "debian12").
var profiles = map[string]releaseProfile{
	"debian12": {
		abi:     regexp.MustCompile(`^6\.1\.0-[0-9]+-amd64$`),
		version: regexp.MustCompile(`^6\.1\.[0-9]+-[0-9]+([+~]deb12u[0-9]+)?$`),
	},
	"debian13": {
		abi:     regexp.MustCompile(`^6\.12\.[0-9]+\+deb13(\.[0-9]+)?-amd64$`),
		version: regexp.MustCompile(`^6\.12\.[0-9]+-[0-9]+([+~]deb13u[0-9]+)?$`),
	},
}
var buildID = regexp.MustCompile(`^[a-f0-9]{40}$`)

// debianProfile 은 지원하는 Debian 릴리스의 규칙을 돌려줍니다.
// distro 도 따로 확인하므로 "debia"+"n12" 같은 이어 붙이기는 통과하지 못합니다.
func debianProfile(distro, release string) (releaseProfile, bool) {
	p, ok := profiles[distro+release]
	return p, ok && distro == "debian"
}

// SupportsDistributionABI는 배포판·릴리스·아키텍처에 맞는 ABI 프로파일이 있는지 확인합니다.
func SupportsDistributionABI(distro, release, arch, abi string) bool {
	p, ok := debianProfile(distro, release)
	return ok && (arch == "x86_64" || arch == "amd64") && p.abi.MatchString(abi)
}

// DistributionForABI 는 uname -r 값이 지원하는 Debian 기본 AMD64 커널이면 배포판과 주 릴리스를 돌려줍니다.
func DistributionForABI(abi string) (distro, release string) {
	for _, release := range []string{"12", "13"} {
		if profiles["debian"+release].abi.MatchString(abi) {
			return "debian", release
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

// KernelFamily는 uname 또는 트랙 키를 분류하며 Ubuntu 패턴과 겹치는 Debian 접미사를 먼저 확인합니다.
func KernelFamily(key string) string {
	switch {
	case IsNativeTrack(key), IsDistributionKernelName(key), nativeArchSuffix.MatchString(key):
		return KernelFamilyDistribution
	case ubuntuKernelName.MatchString(key):
		return KernelFamilyUbuntu
	default:
		return KernelFamilyUnknown
	}
}

// IsUbuntuKernelKey는 해당 커널 키를 Ubuntu 계열로 분류하는지 확인합니다.
func IsUbuntuKernelKey(k string) bool { return KernelFamily(k) == KernelFamilyUbuntu }

// IsDistributionKernelKey는 네이티브 빌더가 담당하는 배포판 계열의 키를 구분합니다.
func IsDistributionKernelKey(k string) bool { return KernelFamily(k) == KernelFamilyDistribution }

// Track은 패키지와 ABI 식별 정보를 검증해서 배포 트랙 키를 만듭니다.
// 트랙 키 안에서는 패키지 버전의 "~" 를 "_t" 로 바꿔 적습니다 (DistributionTrack 이 되돌림).
func (k DistributionKernel) Track() string {
	if k.Arch != "amd64" || !buildID.MatchString(k.BuildID) || !NativeReleaseABI(k.Distro, k.Release, k.ABI, k.Version) {
		return ""
	}
	version := strings.ReplaceAll(k.Version, "~", "_t")
	track := NativeTrackPrefix + strings.Join([]string{k.Distro, k.Release, k.Arch, k.ABI, version, k.BuildID}, "__")
	if len(track) > maxTrackLen {
		return ""
	}
	return track
}

// DistributionTrack은 트랙 키에서 커널 정보를 복원하고 다시 만든 키와 대조합니다.
func DistributionTrack(track string) (DistributionKernel, bool) {
	f := strings.Split(track, "__")
	if len(f) != 7 || f[0] != "native" {
		return DistributionKernel{}, false
	}
	k := DistributionKernel{
		Distro:  f[1],
		Release: f[2],
		Arch:    f[3],
		ABI:     f[4],
		Version: strings.ReplaceAll(f[5], "_t", "~"),
		BuildID: f[6],
	}
	return k, k.Track() == track
}

// NativeTagVersion은 공식 Debian 커널 Git 태그에서 패키지 버전을 복원하고 정규 형식을 검증합니다.
func NativeTagVersion(distro, release, tag string) (string, bool) {
	p, ok := debianProfile(distro, release)
	if !ok || !strings.HasPrefix(tag, "debian/") || strings.Contains(tag, "~") {
		return "", false
	}
	raw := strings.TrimPrefix(tag, "debian/")
	if raw == "" {
		return "", false
	}
	version := strings.ReplaceAll(raw, "_", "~")
	if !p.version.MatchString(version) || "debian/"+strings.ReplaceAll(version, "~", "_") != tag {
		return "", false
	}
	return version, true
}

// NativeReleaseABI는 공식 최신 릴리스 보고의 ABI 이름이 릴리스 프로파일과 패키지 버전에 맞는지 확인합니다.
// 트랙 키(Track)도 같은 규칙을 씁니다.
func NativeReleaseABI(distro, release, abi, version string) bool {
	p, ok := debianProfile(distro, release)
	if !ok || !p.abi.MatchString(abi) || !p.version.MatchString(version) {
		return false
	}
	// Debian 13 은 ABI 이름에 업스트림 버전이 들어 있어 패키지 버전과 같아야 합니다.
	// 예: ABI 6.12.38+deb13-amd64 ↔ 버전 6.12.38-1
	if release == "13" {
		abiUpstream, _, _ := strings.Cut(abi, "+")
		versionUpstream, _, _ := strings.Cut(version, "-")
		return abiUpstream == versionUpstream
	}
	return true
}

const TrixieBlocked = "Debian 13 stock 6.12는 식별·공식 소스 조사 전용입니다. IBT 활성, CONFIG_KLP_BUILD 없음: trixie-security의 정식 linux-image-amd64 업데이트를 설치하고 계획된 재부팅 후 실행 커널을 확인하세요."

// BuildBlock은 해당 배포판 릴리스의 빌드 제한 사유를 반환합니다.
func (k *DistributionKernel) BuildBlock() string {
	if k != nil && k.Distro == "debian" && k.Release == "13" {
		return TrixieBlocked
	}
	return ""
}

// ManagementBlock은 호스트의 식별 실패와 배포판 제한을 관리 화면에 표시할 사유로 모읍니다.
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

// KernelBuildBlock은 릴리스 제한과 식별 정보가 부족한 네이티브 작업 키의 보류 사유를 반환합니다.
func KernelBuildBlock(key string) string {
	if k, ok := DistributionTrack(key); ok {
		return k.BuildBlock()
	}
	if profiles["debian13"].abi.MatchString(key) {
		return TrixieBlocked
	}
	if IsDistributionKernelKey(key) {
		return "정식 패키지 버전과 실행 build ID가 포함된 전체 배포판 트랙이 필요합니다"
	}
	return ""
}

// TrackKey는 기존 Ubuntu 키를 유지하고 네이티브 트랙에는 패키지와 실행 커널의 식별 정보를 요구합니다.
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

// DistributionProof는 인증된 릴리스 빌더가 확인한 서명 이미지 패키지와 소스 DSC의 해시를 기록합니다.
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

// Valid는 트랙과 해시 형식 및 해당 릴리스가 허용한 서명자를 확인합니다.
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

var moduleName = regexp.MustCompile(`^[a-z0-9_]{1,55}$`)

// ValidModuleName 은 모듈 이름이 파일 경로에 써도 안전한 모양인지 봅니다 (영소문자·숫자·_ 1~55자).
func ValidModuleName(name string) bool { return moduleName.MatchString(name) }

// NativeModuleName은 트랙 해시와 버전으로 네이티브 모듈 이름을 만듭니다.
func NativeModuleName(track string, version int) string {
	h := sha256.Sum256([]byte(track))
	if version < 0 {
		return fmt.Sprintf("kpctl_%x_pre%d", h[:12], -version)
	}
	return fmt.Sprintf("kpctl_%x_v%d", h[:12], version)
}

// FixedRelease는 기준 커널에 적용할 변경을 추출한 수정 릴리스의 서명 소스를 식별합니다.
type FixedRelease struct {
	ABI           string `json:"abi"`
	Version       string `json:"version"`
	Revision      string `json:"revision"`
	SourceSHA256  string `json:"source_sha256"`
	PackageSHA256 string `json:"package_sha256"`
	Signer        string `json:"signer"`
}

// ValidFor는 검토한 수정 릴리스가 해당 기준 커널과 커밋에 대응하는지 확인합니다.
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

// DistributionCandidateProof는 검토 대상 패치의 기준·수정 릴리스와 파일 및 해시를 고정합니다.
type DistributionCandidateProof struct {
	Debian      *DebianCommit     `json:"debian_commit,omitempty"`
	Title       string            `json:"title,omitempty"`
	CVEs        []string          `json:"cves"`
	Base        DistributionProof `json:"base"`
	Fixed       FixedRelease      `json:"fixed"`
	Paths       []string          `json:"paths"`
	SHA256      string            `json:"sha256"`
	CandidateID string            `json:"candidate_id"`
	Parent      string            `json:"parent_candidate"`
}

// ReviewedCandidate는 검토한 후보와 그 이전 후보의 증거를 함께 전달합니다.
type ReviewedCandidate struct {
	Pin      DistributionCandidateProof  `json:"pin"`
	Previous *DistributionCandidateProof `json:"previous,omitempty"`
}
