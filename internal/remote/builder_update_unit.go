// 이 파일: 기존 빌더 서비스 계정을 검증하고 갱신할 유닛 파일에 반영합니다.
package remote

import (
	"fmt"
	"regexp"
	"strings"
)

var unitAccountName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validateUnitAccount(user, group string) (string, string, error) {
	if user == "" {
		user = "kpbuild"
	}
	if group == "" {
		group = user
	}
	if !unitAccountName.MatchString(user) || user == "root" {
		return "", "", fmt.Errorf("잘못된 서비스 사용자 %q", user)
	}
	if !unitAccountName.MatchString(group) || group == "root" {
		return "", "", fmt.Errorf("잘못된 서비스 그룹 %q", group)
	}
	return user, group, nil
}

// renderRemoteUbuntuBuilderUnit은 기존 서비스 계정을 실행 사용자와 소유권 검사 양쪽에 반영합니다.
func renderRemoteUbuntuBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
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

func renderRemoteNativeBuilderUnit(tmpl []byte, user, group string) ([]byte, error) {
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
