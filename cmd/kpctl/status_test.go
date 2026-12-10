// 이 파일: kpctl status 호스트 표의 열 문구(준비된 다음 커널·배포 자격)를 시험합니다.
package main

import (
	"strings"
	"testing"

	"kpctl/internal/model"
)

func TestPreparedKernelLabel(t *testing.T) {
	debian := &model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-1"}
	jump := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-58-amd64", Version: "6.1.193-1", BuildID: strings.Repeat("a", 40)}
	cases := []struct {
		name string
		host model.Host
		want string
	}{
		{"Ubuntu", model.Host{}, "준비 필요"},
		{"부팅 대상 우선", model.Host{Status: model.HostStatus{Distribution: debian, BootTarget: &model.BootTarget{Kernel: "6.1.0-58-amd64"}}}, "6.1.0-58-amd64"},
		{"Debian 기본", model.Host{Status: model.HostStatus{Distribution: debian}}, "기준 커널 대기"},
		{"Debian 최신", model.Host{Status: model.HostStatus{Distribution: debian}, NativeLatestVersion: "6.1.192-1", NativeKernelState: "latest"}, "최신 커널 (6.1.0-57-amd64 (6.1.192-1))"},
		{"Debian 뒤처짐", model.Host{Status: model.HostStatus{Distribution: debian}, NativeLatestABI: "6.1.0-58-amd64", NativeLatestVersion: "6.1.193-1", NativeKernelState: "behind"}, "6.1.0-58-amd64 (6.1.193-1) 출시됨"},
		{"Debian 알 수 없는 상태", model.Host{Status: model.HostStatus{Distribution: debian}, NativeLatestVersion: "6.1.193-1", NativeKernelState: "unknown"}, "기준 커널 대기"},
		{"Debian 점프 준비", model.Host{Status: model.HostStatus{Distribution: debian}, NativeJumpTrack: jump.Track()}, "6.1.0-58-amd64 준비 가능"},
	}
	for _, c := range cases {
		if got := preparedKernelLabel(&c.host); got != c.want {
			t.Errorf("%s: preparedKernelLabel = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestHostEligibilityLabel(t *testing.T) {
	h := &model.Host{RolloutEligibility: &model.RolloutEligibility{Status: "blocked_signature", KeyID: "prod", Reason: "MOK 미등록", Warning: "주의"}}
	required, label, blocked := hostEligibilityLabel(h)
	if !blocked || label != "blocked_signature (prod): MOK 미등록 / 경고: 주의" {
		t.Fatalf("label=%q blocked=%v", label, blocked)
	}
	_ = required
	h = &model.Host{Status: model.HostStatus{SignatureRequired: true}}
	if required, label, blocked := hostEligibilityLabel(h); !required || blocked || strings.Contains(label, "blocked") {
		t.Fatalf("required=%v label=%q blocked=%v", required, label, blocked)
	}
}
