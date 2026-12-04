// 이 파일: 컨트롤러 바이너리·설치 묶음·도우미·서비스 유닛을 갱신합니다.
package updater

import (
	"fmt"
	"os"
	"path/filepath"
)

// installController은 컨트롤러와 원격 배포에 쓰는 묶음을 갱신하며 설치한 경로를 순서대로 기록합니다.
func installController(sysRoot, repoDir, binDir string) ([]string, error) {
	var items []string

	// 1) 실행 파일 (/usr/local/bin/kpctl-controller, kpctl)
	for _, name := range []string{"kpctl-controller", "kpctl"} {
		dst := sysPath(sysRoot, "usr/local/bin", name)
		if err := atomicCopyFile(filepath.Join(binDir, name), dst, 0o755); err != nil {
			return items, err
		}
		items = append(items, "/usr/local/bin/"+name)
	}

	// 2) 에이전트 설치 묶음 (/usr/local/share/kpctl/agent)
	agentDir := sysPath(sysRoot, "usr/local/share/kpctl/agent")
	if err := replaceDir(agentDir, func(tmp string) error {
		return populateAgentBundle(tmp, repoDir, binDir)
	}); err != nil {
		return items, fmt.Errorf("에이전트 묶음 갱신 실패: %w", err)
	}
	items = append(items, "/usr/local/share/kpctl/agent")

	// 3) 빌더 설치 묶음 + 자동 업데이트용 kpctl-builder (/usr/local/share/kpctl/builder)
	builderDir := sysPath(sysRoot, "usr/local/share/kpctl/builder")
	if err := replaceDir(builderDir, func(tmp string) error {
		return populateBuilderBundle(tmp, repoDir, binDir)
	}); err != nil {
		return items, fmt.Errorf("빌더 묶음 갱신 실패: %w", err)
	}
	items = append(items, "/usr/local/share/kpctl/builder")

	// 4) CVE 인벤토리 도우미
	cveSrc := filepath.Join(repoDir, "deploy/kpctl-cve-inventory.py")
	if pathExists(cveSrc) {
		if err := atomicCopyFile(cveSrc, sysPath(sysRoot, "usr/local/libexec/kpctl-cve-inventory"), 0o755); err != nil {
			return items, err
		}
		items = append(items, "/usr/local/libexec/kpctl-cve-inventory")
	}

	// 5) systemd 유닛
	units := []string{
		"kpctl-controller.service",
		"kpctl-cve-inventory.service",
		"kpctl-cve-inventory.timer",
		"kpctl-autoenroll.service",
		"kpctl-autoenroll.timer",
	}
	if pathExists(sysPath(sysRoot, "etc/systemd/system/kpctl-dnsmasq.service")) ||
		pathExists(sysPath(sysRoot, "etc/kpctl/dnsmasq.conf")) {
		units = append(units, "kpctl-dnsmasq.service")
	}
	for _, u := range units {
		src := filepath.Join(repoDir, "deploy/systemd", u)
		if !pathExists(src) {
			continue
		}
		if err := atomicCopyFile(src, sysPath(sysRoot, "etc/systemd/system", u), 0o644); err != nil {
			return items, err
		}
		items = append(items, "/etc/systemd/system/"+u)
	}
	return items, nil
}

type bundleFile struct {
	src, dst string
	mode     os.FileMode
}

func copyBundleFiles(dir string, files []bundleFile) error {
	for _, file := range files {
		if err := atomicCopyFile(file.src, filepath.Join(dir, file.dst), file.mode); err != nil {
			return err
		}
	}
	return nil
}

// populateAgentBundle은 호스트에 전송할 에이전트 바이너리와 설치 자료를 준비합니다.
func populateAgentBundle(dir, repoDir, binDir string) error {
	return copyBundleFiles(dir, []bundleFile{
		{filepath.Join(binDir, "kpctl-agent"), "kpctl-agent", 0o755},
		{filepath.Join(repoDir, "deploy/install-agent.sh"), "install-agent.sh", 0o755},
		{filepath.Join(repoDir, "deploy/uninstall-agent.sh"), "uninstall-agent.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-prepare-kernel.py"), "kpctl-prepare-kernel.py", 0o755},
		{filepath.Join(repoDir, "deploy/mirrors.list"), "mirrors.list", 0o644},
		{filepath.Join(repoDir, "deploy/systemd/kpctl-agent.service"), "kpctl-agent.service", 0o644},
		{filepath.Join(repoDir, "configs/reboot-hook.example.sh"), "reboot-hook.example.sh", 0o644},
		{filepath.Join(repoDir, "deploy/kpatch/kpatch"), "kpatch", 0o755},
		{filepath.Join(repoDir, "deploy/kpatch/kpatch.service"), "kpatch.service", 0o644},
	})
}

// populateBuilderBundle은 자체 업데이트용 바이너리와 배포판별 설치 묶음을 함께 준비합니다.
func populateBuilderBundle(dir, repoDir, binDir string) error {
	// 최상위 kpctl-builder (빌드 서버 self_update 대상)
	if err := atomicCopyFile(filepath.Join(binDir, "kpctl-builder"), filepath.Join(dir, "kpctl-builder"), 0o755); err != nil {
		return err
	}
	if err := populateUbuntuBundle(filepath.Join(dir, "ubuntu"), repoDir, binDir); err != nil {
		return err
	}
	return populateNativeBundle(filepath.Join(dir, "debian"), repoDir, binDir)
}

// populateUbuntuBundle은 Ubuntu 빌더에 필요한 도구와 격리 빌드 환경을 묶습니다.
func populateUbuntuBundle(dir, repoDir, binDir string) error {
	if err := copyBundleFiles(dir, []bundleFile{
		{filepath.Join(binDir, "kpctl-builder"), "kpctl-builder", 0o755},
		{filepath.Join(binDir, "kpctl"), "kpctl", 0o755},
		{filepath.Join(repoDir, "deploy/setup-builder.sh"), "setup-builder.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-kernel-debug.sh"), "kpctl-kernel-debug.sh", 0o755},
		{filepath.Join(repoDir, "deploy/systemd/kpctl-builder.service"), "kpctl-builder.service", 0o644},
		{filepath.Join(repoDir, "configs/builder.example.json"), "builder.example.json", 0o644},
		{filepath.Join(repoDir, "deploy/kpctl-kernel-inputs.py"), "kpctl-kernel-inputs.py", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-kpatch-fixes.sh"), "kpctl-kpatch-fixes.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-kpatch-cold-test.py"), "kpctl-kpatch-cold-test.py", 0o755},
		{filepath.Join(repoDir, "deploy/setup-build-environment.sh"), "setup-build-environment.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-build-environment.py"), "kpctl-build-environment.py", 0o755},
	}); err != nil {
		return err
	}
	if err := copyDirTree(filepath.Join(repoDir, "deploy/kpatch-fixes"), filepath.Join(dir, "kpatch-fixes")); err != nil {
		return err
	}
	if err := copyDirTree(filepath.Join(repoDir, "deploy/build-environment"), filepath.Join(dir, "build-environment")); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dir, "builder-flavor"), []byte("ubuntu\n"), 0o644)
}

// populateNativeBundle은 네이티브 빌더의 실행 파일·서비스 유닛과 패치 도구를 묶습니다.
func populateNativeBundle(dir, repoDir, binDir string) error {
	if err := copyBundleFiles(dir, []bundleFile{
		{filepath.Join(binDir, "kpctl-builder"), "kpctl-builder", 0o755},
		{filepath.Join(binDir, "kpctl"), "kpctl", 0o755},
		{filepath.Join(repoDir, "deploy/setup-native-builder.sh"), "setup-native-builder.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-native-builder.py"), "kpctl-native-builder.py", 0o755},
		{filepath.Join(repoDir, "deploy/native_inputs.py"), "native_inputs.py", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-native-work.sh"), "kpctl-native-work.sh", 0o755},
		{filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.service"), "kpctl-native-builder.service", 0o644},
		{filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.timer"), "kpctl-native-builder.timer", 0o644},
		{filepath.Join(repoDir, "deploy/kpctl-kpatch-fixes.sh"), "kpctl-kpatch-fixes.sh", 0o755},
		{filepath.Join(repoDir, "deploy/kpctl-kpatch-cold-test.py"), "kpctl-kpatch-cold-test.py", 0o755},
	}); err != nil {
		return err
	}
	if err := copyDirTree(filepath.Join(repoDir, "deploy/kpatch-fixes"), filepath.Join(dir, "kpatch-fixes")); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(dir, "builder-flavor"), []byte("debian\n"), 0o644)
}
