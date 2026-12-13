// 이 파일: 선택한 역할의 파일을 순서대로 설치하고 systemd 서비스에 반영합니다.
package updater

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// installRoles는 선택된 역할의 설치 결과를 요청 순서대로 모읍니다.
func installRoles(sysRoot, repoDir, binDir string, roles []Role, opts Options) ([]string, error) {
	var installed []string
	for _, role := range roles {
		var items []string
		var err error
		switch role {
		case RoleController:
			items, err = installController(sysRoot, repoDir, binDir)
		case RoleBuilder:
			items, err = installUbuntuBuilder(sysRoot, repoDir, binDir)
		case RoleNativeBuilder:
			items, err = installNativeBuilder(sysRoot, repoDir, binDir)
		default:
			continue
		}
		if err != nil {
			return installed, err
		}
		installed = append(installed, items...)
	}
	return installed, nil
}

// restartServices는 갱신한 유닛을 다시 읽고 역할별 서비스나 활성 타이머에 반영합니다.
func restartServices(sysRoot string, roles []Role, opts Options) error {
	runCtl := opts.SystemctlFunc
	if runCtl == nil {
		runCtl = func(args ...string) (string, error) {
			cmd := exec.Command("systemctl", args...)
			var buf bytes.Buffer
			cmd.Stdout = &buf
			cmd.Stderr = &buf
			err := cmd.Run()
			return strings.TrimSpace(buf.String()), err
		}
	}

	if out, err := runCtl("daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload 실패: %w (%s)", err, out)
	}

	for _, role := range roles {
		switch role {
		case RoleController:
			if out, err := runCtl("restart", "kpctl-controller"); err != nil {
				return fmt.Errorf("kpctl-controller 재시작 실패: %w (%s)", err, out)
			}
			fmt.Fprintln(opts.Stdout, "  kpctl-controller 재시작 완료")
		case RoleBuilder:
			if out, err := runCtl("restart", "kpctl-builder"); err != nil {
				return fmt.Errorf("kpctl-builder 재시작 실패: %w (%s)", err, out)
			}
			fmt.Fprintln(opts.Stdout, "  kpctl-builder 재시작 완료")
		case RoleNativeBuilder:
			// 진행 중인 6시간 oneshot 빌드를 강제 중단하지 않고 타이머를 갱신합니다.
			if _, err := runCtl("is-active", "--quiet", "kpctl-native-builder.timer"); err == nil {
				if out, err := runCtl("restart", "kpctl-native-builder.timer"); err != nil {
					return fmt.Errorf("kpctl-native-builder.timer 재시작 실패: %w (%s)", err, out)
				}
				fmt.Fprintln(opts.Stdout, "  kpctl-native-builder.timer 재시작 완료")
			} else if out, _ := runCtl("is-enabled", "kpctl-native-builder.timer"); strings.TrimSpace(out) == "enabled" {
				// 부팅 때 켜도록 설정된 타이머가 멈춰 있으면 빌더가 컨트롤러에 연락하지 않습니다(연결 끊김).
				if out, err := runCtl("start", "kpctl-native-builder.timer"); err != nil {
					return fmt.Errorf("kpctl-native-builder.timer 시작 실패: %w (%s)", err, out)
				}
				fmt.Fprintln(opts.Stdout, "  kpctl-native-builder.timer 가 멈춰 있어 다시 시작했습니다")
			} else {
				fmt.Fprintln(opts.Stdout, "  kpctl-native-builder.timer 를 사용하지 않아 시작하지 않았습니다 (파일은 갱신됨, 켜려면 systemctl enable --now kpctl-native-builder.timer)")
			}
		}
	}
	return nil
}
