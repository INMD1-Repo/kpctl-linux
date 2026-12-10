// 이 파일: 빌더 유닛에 반영할 기존 서비스 계정을 검증합니다.
package systemdunit

import (
	"fmt"
	"regexp"
)

var unitAccountName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidateUnitAccount는 생략된 사용자와 그룹의 기본값을 채우고 서비스 계정을 검증합니다.
func ValidateUnitAccount(user, group string) (string, string, error) {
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
