// 이 파일: 기존 빌더의 서비스 계정을 보존하면서 배포판별 바이너리와 유닛을 설치합니다.
package updater

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/fsutil"
	"kpctl/internal/systemdunit"
)

// installUbuntuBuilder는 기존 빌드 환경과 계정을 확인해 Ubuntu 빌더 파일을 갱신합니다.
func installUbuntuBuilder(sysRoot, repoDir, binDir string) ([]string, error) {
	installed := installLog{sysRoot: sysRoot}

	const unitDst = "/etc/systemd/system/kpctl-builder.service"
	buildUser, buildGroup, err := readUnitUserGroup(sysPath(sysRoot, unitDst))
	if err != nil {
		return installed.items, err
	}

	// 1) 바이너리
	for _, name := range []string{"kpctl-builder", "kpctl"} {
		src := filepath.Join(binDir, name)
		if !pathExists(src) {
			continue
		}
		if err := installed.copy(src, "/usr/local/bin/"+name, 0o755); err != nil {
			return installed.items, err
		}
	}

	// 2) 디버그 심볼·커널 입력 도우미
	if err := installed.copy(filepath.Join(repoDir, "deploy/kpctl-kernel-debug.sh"), "/usr/local/sbin/kpctl-kernel-debug", 0o755); err != nil {
		return installed.items, err
	}
	if err := installed.copy(filepath.Join(repoDir, "deploy/kpctl-kernel-inputs.py"), "/usr/local/libexec/kpctl-kernel-inputs", 0o755); err != nil {
		return installed.items, err
	}

	// 3) sandbox 빌드 환경 도우미 (설치되어 있거나 기본 sandbox 빌더인 경우)
	if pathExists(sysPath(sysRoot, "usr/local/libexec/kpctl-build-environment")) ||
		pathExists(sysPath(sysRoot, "usr/local/share/kpctl/build-environment")) {
		if err := installed.copy(filepath.Join(repoDir, "deploy/kpctl-build-environment.py"), "/usr/local/libexec/kpctl-build-environment", 0o755); err != nil {
			return installed.items, err
		}

		if err := installed.replaceDir("/usr/local/share/kpctl/build-environment", func(tmp string) error {
			for _, asset := range []string{"Containerfile", "install-packages.sh", "configure-apt.sh", "toolchain-pins.sh"} {
				if err := fsutil.CopyFileAtomic(filepath.Join(repoDir, "deploy/build-environment", asset), filepath.Join(tmp, asset), 0o644); err != nil {
					return err
				}
			}
			for _, helper := range []string{"kpctl-kpatch-fixes.sh", "kpctl-kpatch-cold-test.py"} {
				if err := fsutil.CopyFileAtomic(filepath.Join(repoDir, "deploy", helper), filepath.Join(tmp, helper), 0o644); err != nil {
					return err
				}
			}
			return copyDirTree(filepath.Join(repoDir, "deploy/kpatch-fixes"), filepath.Join(tmp, "kpatch-fixes"))
		}); err != nil {
			return installed.items, fmt.Errorf("빌드 환경 레시피 갱신 실패: %w", err)
		}
	}

	// 4) systemd 서비스 (기존 User=/Group= 보존)
	unitTmpl, err := os.ReadFile(filepath.Join(repoDir, "deploy/systemd/kpctl-builder.service"))
	if err != nil {
		return installed.items, err
	}
	rendered, err := systemdunit.UbuntuBuilder(unitTmpl, buildUser, buildGroup)
	if err != nil {
		return installed.items, err
	}
	if err := installed.write(unitDst, rendered, 0o644); err != nil {
		return installed.items, err
	}

	return installed.items, nil
}

// 컨트롤러의 전송 묶음과 빌더 자체 갱신에서 같은 런타임 파일을 설치합니다.
// 새 드라이버가 실행되기 전에 해당 드라이버의 모듈을 먼저 배치합니다.
var nativeBuilderScripts = []string{
	"native_inputs.py", "debian_history.py", "debian_candidates.py",
	"debian_trials.py", "debian_collector.py", "kpctl-native-builder.py", "kpctl-native-work.sh",
}

// installNativeBuilder는 네이티브 빌더의 계정을 유지하며 도우미·서비스·타이머를 갱신합니다.
func installNativeBuilder(sysRoot, repoDir, binDir string) ([]string, error) {
	installed := installLog{sysRoot: sysRoot}

	const unitDst = "/etc/systemd/system/kpctl-native-builder.service"
	buildUser, buildGroup, err := readUnitUserGroup(sysPath(sysRoot, unitDst))
	if err != nil {
		return installed.items, err
	}

	// 1) 바이너리
	for _, name := range []string{"kpctl-builder", "kpctl"} {
		src := filepath.Join(binDir, name)
		if !pathExists(src) {
			continue
		}
		if err := installed.copy(src, "/usr/local/bin/"+name, 0o755); err != nil {
			return installed.items, err
		}
	}

	// 2) 네이티브 빌더 스크립트 (/opt/kpctl/native-builder)
	for _, name := range nativeBuilderScripts {
		if err := installed.copy(filepath.Join(repoDir, "deploy", name), "/opt/kpctl/native-builder/"+name, 0o755); err != nil {
			return installed.items, err
		}
	}

	// 3) systemd 서비스·타이머 (기존 User=/Group= 보존)
	svcTmpl, err := os.ReadFile(filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.service"))
	if err != nil {
		return installed.items, err
	}
	rendered, err := systemdunit.NativeBuilder(svcTmpl, buildUser, buildGroup)
	if err != nil {
		return installed.items, err
	}
	if err := installed.write(unitDst, rendered, 0o644); err != nil {
		return installed.items, err
	}
	if err := installed.copy(filepath.Join(repoDir, "deploy/systemd/kpctl-native-builder.timer"), "/etc/systemd/system/kpctl-native-builder.timer", 0o644); err != nil {
		return installed.items, err
	}

	return installed.items, nil
}

func readUnitUserGroup(unitPath string) (string, string, error) {
	data, err := os.ReadFile(unitPath)
	if err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	var user, group string
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "User":
			user = strings.TrimSpace(value)
		case "Group":
			group = strings.TrimSpace(value)
		}
	}
	user, group, err = systemdunit.ValidateUnitAccount(user, group)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", unitPath, err)
	}
	return user, group, nil
}
