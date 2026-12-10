// 이 파일: 에이전트 등록 정보 대조와 배포판별 강제 설치 조건을 검증합니다.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/model"
	"kpctl/internal/remote"
)

func writeAgentTestBundle(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "kpctl-agent")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"install-agent.sh", "uninstall-agent.sh", "kpctl-agent.service", "reboot-hook.example.sh", "kpctl-prepare-kernel.py"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mirrors := "official amd64 https://archive.example/ubuntu\nofficial arm64 https://ports.example/ubuntu\n"
	if err := os.WriteFile(filepath.Join(dir, "mirrors.list"), []byte(mirrors), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationDifferences(t *testing.T) {
	facts := remote.Facts{Distro: "ubuntu", Release: "24.04", Arch: "x86_64", Kernel: "6.8.0-85-generic"}
	info := model.AgentInfo{OS: facts.Distro, OSVersion: facts.Release, Arch: "amd64", Kernel: facts.Kernel}
	if got := registrationDifferences(facts, &info); len(got) != 0 {
		t.Fatal("matching host", got)
	}
	if got := registrationDifferences(facts, nil); len(got) != 0 {
		t.Fatal("legacy host", got)
	}
	info.OS, info.OSVersion, info.Arch, info.Kernel = "debian", "12", "arm64", "6.1.0-57-arm64"
	if got := registrationDifferences(facts, &info); len(got) != 4 {
		t.Fatal("missing SSH discrepancies", got)
	}
}

func TestAgentForceInstallRespectsSupportedOS(t *testing.T) {
	bundle := t.TempDir()
	writeAgentTestBundle(t, bundle)
	token := filepath.Join(t.TempDir(), "enroll-token")
	if err := os.WriteFile(token, []byte("fixture-enroll-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KPCTL_SSH_KEY_DIR", t.TempDir())
	t.Setenv("KPCTL_SSH_KEY", "")
	for _, distro := range []string{"alpine", "debian", "ubuntu"} {
		t.Run(distro, func(t *testing.T) {
			dir := t.TempDir()
			// All three hosts fail the livepatch prerequisite.
			facts := "hostname=node\nuid=0\nsudo=ok\narch=x86_64\nkernel=6.1.0-57-amd64\ndistro=" + distro + "\nrelease=12\ncodename=bookworm\ncontroller=200\nlivepatch=no\n"
			calls := fakeBuilderHost(t, dir, facts)
			results, err := runAgentInstall(nil, []string{"-force", "-controller-url", "https://ctl.example", "-bundle", bundle, "-enroll-token-file", token, "-log-dir", dir, "node"})
			commands, readErr := os.ReadFile(calls)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if distro == "alpine" {
				if err == nil || len(results) != 1 || results[0].result != "점검 실패" || !strings.Contains(results[0].note, "alpine") {
					t.Fatalf("unsupported force install: %+v, %v", results, err)
				}
				if reachedInstallStaging(string(commands)) {
					t.Fatalf("unsupported host reached the staging step: %s", commands)
				}
			} else if !reachedInstallStaging(string(commands)) {
				t.Fatalf("supported force install stopped before staging: %+v, %v, %s", results, err, commands)
			}
		})
	}
}

// reachedInstallStaging 은 원격 명령 기록에 설치 임시 디렉터리 생성(mktemp)이 있는지 봅니다.
// 경로 인자를 따옴표로 감싸든(mktemp -d '/tmp/kpctl-install.XXXXXX') 아니든 같게 봅니다.
func reachedInstallStaging(commands string) bool {
	for _, line := range strings.Split(commands, "\n") {
		if strings.HasPrefix(line, "mktemp -d ") && strings.Contains(line, "/tmp/kpctl-install.") {
			return true
		}
	}
	return false
}
