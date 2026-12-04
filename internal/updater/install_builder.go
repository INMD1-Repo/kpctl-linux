// 이 파일: 기존 빌더의 서비스 계정을 보존하면서 배포판별 바이너리와 유닛을 설치합니다.
package updater

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// installUbuntuBuilder는 기존 빌드 환경과 계정을 확인해 Ubuntu 빌더 파일을 갱신합니다.
func installUbuntuBuilder(sysRoot, repoDir, binDir string) ([]string, error) {
	var items []string

	unitDst := sysPath(sysRoot, "etc/systemd/system/kpctl-builder.service")
	buildUser, buildGroup := readUnitUserGroup(unitDst)

	// 1) 바이너리
	for _, name := range []string{"kpctl-builder", "kpctl"} {
		src := filepath.Join(binDir, name)
		if !pathExists(src) {
			continue
		}
		dst := sysPath(sysRoot, "usr/local/bin", name)
		if err := atomicCopyFile(src, dst, 0o755); err != nil {
			return items, err
		}
		items = append(items, "/usr/local/bin/"+name)
	}

	// 2) 디버그 심볼·커널 입력 도우미
	if err := atomicCopyFile(filepath.Join(repoDir, "deploy/kpctl-kernel-debug.sh"), sysPath(sysRoot, "usr/local/sbin/kpctl-kernel-debug"), 0o755); err != nil {
		return items, err
	}
	items = append(items, "/usr/local/sbin/kpctl-kernel-debug")
	if err := atomicCopyFile(filepath.Join(repoDir, "deploy/kpctl-kernel-inputs.py"), sysPath(sysRoot, "usr/local/libexec/kpctl-kernel-inputs"), 0o755); err != nil {
		return items, err
	}
	items = append(items, "/usr/local/libexec/kpctl-kernel-inputs")

	// 3) sandbox 빌드 환경 도우미 (설치되어 있거나 기본 sandbox 빌더인 경우)
	if pathExists(sysPath(sysRoot, "usr/local/libexec/kpctl-build-environment")) ||
		pathExists(sysPath(sysRoot, "usr/local/share/kpctl/build-environment")) {
		if err := atomicCopyFile(filepath.Join(repoDir, "deploy/kpctl-build-environment.py"), sysPath(sysRoot, "usr/local/libexec/kpctl-build-environment"), 0o755); err != nil {
			return items, err
		}
		items = append(items, "/usr/local/libexec/kpctl-build-environment")

		envDir := sysPath(sysRoot, "usr/local/share/kpctl/build-environment")
		if err := replaceDir(envDir, func(tmp string) error {
			for _, asset := range []string{"Containerfile", "install-packages.sh", "configure-apt.sh", "toolchain-pins.sh"} {
				if err := atomicCopyFile(filepath.Join(repoDir, "deploy/build-environment", asset), filepath.Join(tmp, asset), 0o644); err != nil {
					return err
				}
			}
			for _, helper := range []string{"kpctl-kpatch-fixes.sh", "kpctl-kpatch-cold-test.py"} {
				if err := atomicCopyFile(filepath.Join(repoDir, "deploy", helper), filepath.Join(tmp, helper), 0o644); err != nil {
					return err
				}
			}
			return copyDirTree(filepath.Join(repoDir, "deploy/kpatch-fixes"), filepath.Join(tmp, "kpatch-fixes"))
		}); err != nil {
			return items, fmt.Errorf("빌드 환경 레시피 갱신 실패: %w", err)
		}
		items = append(items, "/usr/local/share/kpctl/build-environment")
	}

	// 4) systemd 서비스 (기존 User=/Group= 보존)
	unitTmpl, err := os.ReadFile(filepath.Join(repoDir, "deploy/systemd/kpctl-builder.service"))
	if err != nil {
		return items, err
	}
	rendered, err := renderUbuntuBuilderUnit(unitTmpl, buildUser, buildGroup)
	if err != nil {
		return items, err
	}
	if err := atomicWriteFile(unitDst, rendered, 0o644); err != nil {
		return items, err
	}
	items = append(items, "/etc/systemd/system/kpctl-builder.service")

	return items, nil
}

// installNativeBuilder는 네이티브 빌더의 계정을 유지하며 도우미·서비스·타이머를 갱신합니다.
func installNativeBuilder(sysRoot, repoDir, binDir string) ([]string, error) {
	var items []string

	unitDst := sysPath(sysRoot, "etc/systemd/system/kpctl-native-builder.service")
	buildUser, buildGroup := readUnitUserGroup(unitDst)

	// 1) 바이너리
	for _, name := range []string{"kpctl-builder", "kpctl"} {
		src := filepath.Join(binDir, name)
		if !pathExists(src) {
			continue
		}
		dst := sysPath(sysRoot, "usr/local/bin", name)
		if err := atomicCopyFile(src, dst, 0o755); err != nil {
			return items, err
		}
		items = append(items, "/usr/local/bin/"+name)
	}

	// 2) 네이티브 빌더 스크립트 (/opt/kpctl/native-builder)
	optDir := sysPath(sysRoot, "opt/kpctl/native-builder")
	for _, name := range []string{"kpctl-native-builder.py", "native_inputs.py", "kpctl-native-work.sh"} {
		if err := atomicCopyFile(filepath.Join(repoDir, "deploy", name), filepath.Join(optDir, name), 0o755); err != nil {
			return items, err
		}
		items = append(items, "/opt/kpctl/native-builder/"+name)
	}

	// 3) systemd 서비스·타이머 (기존 User=/Group= 보존)
	svcTmpl, err := os.ReadFile(filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.service"))
	if err != nil {
		return items, err
	}
	rendered, err := renderNativeBuilderUnit(svcTmpl, buildUser, buildGroup)
	if err != nil {
		return items, err
	}
	if err := atomicWriteFile(unitDst, rendered, 0o644); err != nil {
		return items, err
	}
	items = append(items, "/etc/systemd/system/kpctl-native-builder.service")

	timerDst := sysPath(sysRoot, "etc/systemd/system/kpctl-native-builder.timer")
	if err := atomicCopyFile(filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.timer"), timerDst, 0o644); err != nil {
		return items, err
	}
	items = append(items, "/etc/systemd/system/kpctl-native-builder.timer")

	return items, nil
}

func readUnitUserGroup(unitPath string) (string, string) {
	u, g := "kpbuild", "kpbuild"
	data, err := os.ReadFile(unitPath)
	if err != nil {
		return u, g
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "User=") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "User=")); v != "" {
				u = v
			}
		}
		if strings.HasPrefix(line, "Group=") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "Group=")); v != "" {
				g = v
			}
		}
	}
	return u, g
}

// renderUbuntuBuilderUnit은 기존 서비스 계정을 실행 사용자와 시작 전 소유권 검사에 반영합니다.
func renderUbuntuBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
	lines := strings.Split(string(tmpl), "\n")
	userOK, ownerOK := false, false
	for i, line := range lines {
		switch {
		case line == "User=kpbuild":
			line = "User=" + user
			userOK = true
		case line == "Group=kpbuild":
			line = "Group=" + group
		default:
			if strings.Contains(line, "= kpbuild:1 ]") {
				line = strings.ReplaceAll(line, "= kpbuild:1 ]", "= "+user+":1 ]")
				ownerOK = true
			}
			line = strings.ReplaceAll(line, "~kpbuild", "~"+user)
			line = strings.ReplaceAll(line, "# kpbuild 소유", "# "+user+" 소유")
		}
		lines[i] = line
	}
	if !userOK || !ownerOK {
		return nil, fmt.Errorf("kpctl-builder.service 계정 치환 실패 (User=%v, ownerCheck=%v)", userOK, ownerOK)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func renderNativeBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
	lines := strings.Split(string(tmpl), "\n")
	userOK := false
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "User="):
			lines[i] = "User=" + user
			userOK = true
		case strings.HasPrefix(line, "Group="):
			lines[i] = "Group=" + group
		}
	}
	if !userOK {
		return nil, fmt.Errorf("kpctl-native-builder.service 계정 치환 실패")
	}
	return []byte(strings.Join(lines, "\n")), nil
}
