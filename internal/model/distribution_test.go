// 이 파일: 배포판의 식별 정보와 커널 트랙 분류 및 빌드 제한을 검사합니다.
package model

import (
	"strings"
	"testing"
)

func TestKernelFamily(t *testing.T) {
	for family, kernels := range map[string][]string{
		KernelFamilyUnknown: {"", "custom"},
		KernelFamilyDistribution: {"native__invalid", "6.1.0-57-amd64", "6.1.0-57-cloud-amd64", "6.1.0-57-arm64",
			"6.1.0-0.deb11.17-amd64", "6.12.12+bpo-amd64", "custom-arm64", "custom.x86_64+debug",
			"6.12.48+deb13-amd64", "5.14.0-570.el9_6.x86_64", "5.14.0-570.el9.aarch64"},
		KernelFamilyUbuntu: {"6.8.0-85-generic", "6.8.0-85-aws", "5.4.0-216-generic", "6.8.0-85-lowlatency", "6.8.0-85-generic-64k"},
	} {
		for _, k := range kernels {
			if got := KernelFamily(k); got != family {
				t.Errorf("KernelFamily(%q) = %q, want %q", k, got, family)
			}
			if family == KernelFamilyDistribution && (KernelBuildBlock(k) == "" || (HostStatus{Kernel: k, KernelSignature: "Ubuntu 1.2-generic 1.2"}).TrackKey() != "") {
				t.Errorf("ambiguous native release %q has a usable track", k)
			}
		}
	}
}

func TestDistributionTrackSeparation(t *testing.T) {
	k := DistributionKernel{"debian", "12", "amd64", "6.1.0-57-amd64", "6.1.192-1", strings.Repeat("a", 40)}
	original := k.Track()
	if original == "" {
		t.Fatal("unrecognized Debian track")
	}
	k.Version = "6.1.192-2"
	if k.Track() == original || NativeModuleName(k.Track(), 1) == NativeModuleName(original, 1) {
		t.Fatal("identical ABI confused two package revisions")
	}
	k.Version = "6.1.192-2~deb12u1"
	other, ok := DistributionTrack(k.Track())
	if !ok || other != k {
		t.Fatal("version escaping failed")
	}
	for _, change := range []func(*DistributionKernel){func(k *DistributionKernel) { k.Arch = "arm64" }, func(k *DistributionKernel) { k.Distro = "debian1"; k.Release = "2" }, func(k *DistributionKernel) { k.ABI = "6.1.0-57-rt-amd64" }, func(k *DistributionKernel) { k.Version = "6.1.192-1~bpo12+1" }, func(k *DistributionKernel) { k.Release = "14" }} {
		v := k
		change(&v)
		if v.Track() != "" {
			t.Fatalf("unsupported target %+v", v)
		}
	}
	if !SupportsDistributionABI("debian", "13", "x86_64", "6.12.118+deb13.1-amd64") {
		t.Fatal("Debian ABI update")
	}
}

func TestDistributionKernelNames(t *testing.T) {
	for abi, want := range map[string][2]string{
		"6.1.0-57-amd64":         {"debian", "12"},
		"6.12.118+deb13-amd64":   {"debian", "13"},
		"6.12.118+deb13.1-amd64": {"debian", "13"},
		"6.1.0-57-arm64":         {"", ""},
		"6.8.0-136-generic":      {"", ""},
	} {
		d, r := DistributionForABI(abi)
		if d != want[0] || r != want[1] {
			t.Errorf("DistributionForABI(%q) = %q %q, want %q %q", abi, d, r, want[0], want[1])
		}
	}
	for name, native := range map[string]bool{"6.12.118+deb13-amd64": true, "6.1.0-57-amd64": true, "6.1.0-57-arm64": true, "6.1.0-7.vendor.x86_64": true,
		"6.1.0-57-686-pae": true, "6.1.0-57-rt-amd64": true, "6.1.0-57-cloud-arm64": true, "6.12.118+deb13.1-cloud-amd64": true,
		"6.8.0-136-generic": false, "6.8.0-1030-aws": false, "5.15.0-160-lowlatency": false, "6.8.0-1015-raspi": false,
		"10.0.0.175": false, "build-node": false, "node.example.test": false, "x86_64": false,
		"10.0.0-build-amd64": false, "10.0.0-rack.x86_64": false, "1.2.3-db-arm64": false,
	} {
		if IsDistributionKernelName(name) != native {
			t.Errorf("IsDistributionKernelName(%q) = %v", name, !native)
		}
	}
	if DistroLabel("debian") != "Debian" || DistroLabel("") != "알 수 없는 OS" || DistroLabel("alpine") != "alpine" {
		t.Error("DistroLabel")
	}
}

func TestNativeTagVersion(t *testing.T) {
	for _, tc := range []struct {
		distro, release, tag string
		want                 string
		ok                   bool
	}{
		{"debian", "12", "debian/6.1.192-3", "6.1.192-3", true},
		{"debian", "12", "debian/6.1.192-3_deb12u1", "6.1.192-3~deb12u1", true},
		{"debian", "12", "debian/6.1.192-3+deb12u1", "6.1.192-3+deb12u1", true},
		{"debian", "13", "debian/6.12.118-1", "6.12.118-1", true},
		{"debian", "13", "debian/6.12.118-1_deb13u1", "6.12.118-1~deb13u1", true},
		{"debian", "12", "debian/", "", false},
		{"debian", "12", "", "", false},
		{"debian", "12", "6.1.192-3", "", false},
		{"debian", "12", "Ubuntu-6.8.0-90.90", "", false},
		{"debian", "12", "debian/6.1.192-3~deb12u1", "", false},
		{"debian", "12", "debian/6.12.118-1", "", false},
		{"debian", "13", "debian/6.1.192-3", "", false},
		{"debian", "12", "debian/6.1.192-1_bpo12+1", "", false},
		{"debian", "12", "debian/6.1.192-3_deb12u1_extra", "", false},
		{"debian1", "2", "debian/6.1.192-3", "", false},
		{"ubuntu", "24.04", "debian/6.1.192-3", "", false},
		{"debian", "14", "debian/6.1.192-3", "", false},
	} {
		got, ok := NativeTagVersion(tc.distro, tc.release, tc.tag)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NativeTagVersion(%q, %q, %q) = (%q, %v), want (%q, %v)", tc.distro, tc.release, tc.tag, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNativeReleaseABI(t *testing.T) {
	for _, tc := range []struct {
		release, abi, version string
		want                  bool
	}{
		{"12", "6.1.0-58-amd64", "6.1.194-1", true},
		{"12", "6.1.0-58-amd64", "6.1.194-1~deb12u1", true},
		{"12", "6.12.118+deb13-amd64", "6.1.194-1", false},
		{"12", "", "6.1.194-1", false},
		{"13", "6.12.118+deb13-amd64", "6.12.118-1", true},
		{"13", "6.12.119+deb13-amd64", "6.12.118-1", false},
	} {
		if got := NativeReleaseABI("debian", tc.release, tc.abi, tc.version); got != tc.want {
			t.Errorf("NativeReleaseABI(%q, %q, %q) = %v, want %v", tc.release, tc.abi, tc.version, got, tc.want)
		}
	}
}

func TestNativeTrackHelpers(t *testing.T) {
	for name, want := range map[string]bool{"native__debian__12": true, "native__": true, "native_x": false, "6.8.0-85-generic": false, "": false} {
		if got := IsNativeTrack(name); got != want {
			t.Errorf("IsNativeTrack(%q) = %v, want %v", name, got, want)
		}
	}
	for name, want := range map[string]bool{"kpctl_abc_v1": true, "a": true, strings.Repeat("a", 55): true, strings.Repeat("a", 56): false, "": false, "Upper": false, "../x": false, "a-b": false} {
		if got := ValidModuleName(name); got != want {
			t.Errorf("ValidModuleName(%q) = %v, want %v", name, got, want)
		}
	}
}

// Track 과 NativeReleaseABI 는 같은 ABI·버전 규칙을 써야 합니다.
func TestTrackFollowsNativeReleaseABI(t *testing.T) {
	id := strings.Repeat("b", 40)
	cases := []struct {
		release, abi, version string
		want                  bool
	}{
		{"12", "6.1.0-57-amd64", "6.1.192-1", true},
		{"12", "6.1.0-57-amd64", "6.1.192-1~deb12u1", true},
		{"12", "6.1.0-57-arm64", "6.1.192-1", false},
		{"12", "6.1.0-57-amd64", "6.12.1-1", false},
		{"13", "6.12.48+deb13-amd64", "6.12.48-1", true},
		{"13", "6.12.48+deb13-amd64", "6.12.49-1", false}, // 업스트림 버전 불일치
		{"14", "6.12.48+deb13-amd64", "6.12.48-1", false},
	}
	for _, c := range cases {
		if got := NativeReleaseABI("debian", c.release, c.abi, c.version); got != c.want {
			t.Errorf("NativeReleaseABI(%s, %s, %s) = %v, want %v", c.release, c.abi, c.version, got, c.want)
		}
		k := DistributionKernel{Distro: "debian", Release: c.release, Arch: "amd64", ABI: c.abi, Version: c.version, BuildID: id}
		if got := k.Track() != ""; got != c.want {
			t.Errorf("Track(%+v) 생성 = %v, want %v", k, got, c.want)
		}
	}
	if NativeReleaseABI("debia", "n12", "6.1.0-57-amd64", "6.1.192-1") {
		t.Error("배포판·릴리스 이어 붙이기를 허용함")
	}
	k := DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-1~deb12u1", BuildID: id}
	if track := k.Track(); !strings.Contains(track, "6.1.192-1_tdeb12u1") || !IsNativeTrack(track) {
		t.Errorf("~ 인코딩이 바뀌었습니다: %q", track)
	}
	k.Arch = "x86_64"
	if k.Track() != "" {
		t.Error("amd64 외 아키텍처 트랙 허용")
	}
}
