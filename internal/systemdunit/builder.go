// 이 파일: Ubuntu·Debian 빌더 서비스 템플릿에 설치된 계정을 반영합니다.
package systemdunit

import (
	"fmt"
	"strings"
)

// UbuntuBuilder는 기존 서비스 계정을 실행 사용자와 소유권 검사 양쪽에 반영합니다.
func UbuntuBuilder(tmpl []byte, user, group string) ([]byte, error) {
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

// NativeBuilder는 네이티브 빌더 서비스의 사용자와 그룹을 지정합니다.
func NativeBuilder(tmpl []byte, user, group string) ([]byte, error) {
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
