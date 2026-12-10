// 이 파일: model 패키지의 TestBootTargetIDMatchesKernelPreparationRecord 회귀 시험.
package model

import (
	"strings"
	"testing"
)

func TestBootTargetIDMatchesKernelPreparationRecord(t *testing.T) {
	// Shared protocol vector with test/kernel_prepare_test.py.
	target := BootTarget{
		Kernel: "6.8.0-86-generic", PackageVersion: "6.8.0-86.86",
		Entry:         "gnulinux-advanced-abc>gnulinux-6.8.0-86-generic-advanced-abc",
		FallbackEntry: "gnulinux-advanced-abc>gnulinux-6.8.0-85-generic-advanced-abc",
		ImageSHA256:   strings.Repeat("a", 64), InitrdSHA256: strings.Repeat("b", 64),
		ConfigSHA256: strings.Repeat("c", 64), GrubSHA256: strings.Repeat("d", 64),
	}
	const expected = "0a3008930c2a6f3c644d9e3e99bf9473b9a374a19cd739c67eaf175c71ef6878"
	if got := BootTargetID(target); got != expected {
		t.Fatalf("boot target ID = %s, want preparation protocol ID %s", got, expected)
	}
}

func TestGrubEntryMatches(t *testing.T) {
	for entry, want := range map[string]bool{
		"gnulinux-advanced-abc-123>gnulinux-6.8.0-86-generic-advanced-abc-123": true,
		"gnulinux-advanced-abc>gnulinux-6.8.0-85-generic-advanced-abc":         false, // 다른 커널
		"gnulinux-advanced-xyz>gnulinux-6.8.0-86-generic-advanced-abc":         false, // UUID 문자 아님
		"gnulinux-6.8.0-86-generic-advanced-abc":                               false, // 하위 메뉴 없음
		"gnulinux-advanced-abc>gnulinux-6.8.0-86-generic-advanced-abc>x":       false,
	} {
		if got := grubEntryMatches(entry, "6.8.0-86-generic"); got != want {
			t.Errorf("grubEntryMatches(%q) = %v, want %v", entry, got, want)
		}
	}
	// 커널 이름의 '.' 은 정규식 와일드카드가 아니어야 합니다.
	if grubEntryMatches("gnulinux-advanced-abc>gnulinux-6x8x0-86-generic-advanced-abc", "6.8.0-86-generic") {
		t.Error("커널 이름을 문자 그대로 비교하지 않음")
	}
}
