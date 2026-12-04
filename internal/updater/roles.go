// 이 파일: 설치된 역할을 감지하고 사용자가 지정한 업데이트 역할을 해석합니다.
package updater

import (
	"fmt"
	"sort"
	"strings"
)

// RoleLabel 은 역할의 한글 표시 이름입니다.
func RoleLabel(r Role) string {
	switch r {
	case RoleController:
		return "컨트롤러 (kpctl-controller)"
	case RoleBuilder:
		return "Ubuntu 빌더 (kpctl-builder)"
	case RoleNativeBuilder:
		return "Debian 네이티브 빌더 (kpctl-native-builder)"
	default:
		return string(r)
	}
}

// DetectRoles 는 sysRoot 아래에 설치된 kpctl 역할을 자동 감지합니다.
func DetectRoles(sysRoot string) []Role {
	var roles []Role
	if pathExists(sysPath(sysRoot, "etc/systemd/system/kpctl-controller.service")) ||
		pathExists(sysPath(sysRoot, "etc/kpctl/controller.json")) ||
		pathExists(sysPath(sysRoot, "usr/local/bin/kpctl-controller")) {
		roles = append(roles, RoleController)
	}
	if pathExists(sysPath(sysRoot, "etc/systemd/system/kpctl-builder.service")) ||
		pathExists(sysPath(sysRoot, "etc/kpctl/builder.json")) {
		roles = append(roles, RoleBuilder)
	}
	if pathExists(sysPath(sysRoot, "etc/systemd/system/kpctl-native-builder.service")) ||
		pathExists(sysPath(sysRoot, "etc/systemd/system/kpctl-native-builder.timer")) ||
		pathExists(sysPath(sysRoot, "etc/kpctl/native-builder/worker.json")) ||
		pathExists(sysPath(sysRoot, "opt/kpctl/native-builder/kpctl-native-builder.py")) {
		roles = append(roles, RoleNativeBuilder)
	}
	return roles
}

// ParseRoles 는 -role 플래그("auto" 또는 쉼표 구분 역할 목록)를 해석합니다.
func ParseRoles(spec string) ([]Role, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "auto" {
		return nil, nil
	}
	seen := map[Role]bool{}
	var out []Role
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var r Role
		switch part {
		case "controller":
			r = RoleController
		case "builder", "ubuntu-builder":
			r = RoleBuilder
		case "native-builder", "native":
			r = RoleNativeBuilder
		default:
			return nil, fmt.Errorf("알 수 없는 역할 %q (auto, controller, builder, native-builder 중 선택)", part)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out, nil
}

func sameRoleSet(installed []string, target []Role) bool {
	if len(installed) != len(target) {
		return false
	}
	a := append([]string(nil), installed...)
	b := make([]string, len(target))
	for i, r := range target {
		b[i] = string(r)
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasRole(roles []Role, target Role) bool {
	for _, r := range roles {
		if r == target {
			return true
		}
	}
	return false
}

func formatRoles(roles []Role) string {
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = RoleLabel(r)
	}
	return strings.Join(names, ", ")
}
