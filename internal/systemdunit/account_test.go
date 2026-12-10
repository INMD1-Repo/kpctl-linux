// 이 파일: 빌더 서비스 계정의 기본 사용자·그룹과 거부할 이름을 검사합니다.
package systemdunit

import "testing"

func TestValidateUnitAccount(t *testing.T) {
	for _, tc := range []struct {
		name, user, group, wantUser, wantGroup string
		wantErr                                bool
	}{
		{name: "default account", wantUser: "kpbuild", wantGroup: "kpbuild"},
		{name: "missing group", user: "builder", wantUser: "builder", wantGroup: "builder"},
		{name: "explicit group", user: "builder", group: "build-team", wantUser: "builder", wantGroup: "build-team"},
		{name: "root user", user: "root", group: "build-team", wantErr: true},
		{name: "root group", user: "builder", group: "root", wantErr: true},
		{name: "invalid user", user: "12", wantErr: true},
		{name: "invalid group", user: "builder", group: "build team", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, group, err := ValidateUnitAccount(tc.user, tc.group)
			if (err != nil) != tc.wantErr || user != tc.wantUser || group != tc.wantGroup {
				t.Fatalf("ValidateUnitAccount(%q, %q) = (%q, %q, %v)", tc.user, tc.group, user, group, err)
			}
		})
	}
}
