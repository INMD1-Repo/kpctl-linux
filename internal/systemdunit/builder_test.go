// 이 파일: 빌더 유닛의 기본 계정 보존과 사용자·그룹 치환 결과를 바이트 단위로 검사합니다.
package systemdunit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuilderUnits(t *testing.T) {
	for _, unit := range []struct {
		file   string
		render func([]byte, string, string) ([]byte, error)
	}{
		{"kpctl-builder.service", UbuntuBuilder},
		{"kpctl-native-builder.service", NativeBuilder},
	} {
		t.Run(unit.file, func(t *testing.T) {
			template, err := os.ReadFile(filepath.Join("../../deploy/systemd", unit.file))
			if err != nil {
				t.Fatal(err)
			}
			for _, account := range []struct{ user, group string }{{"kpbuild", "kpbuild"}, {"builduser", "buildgroup"}} {
				got, err := unit.render(template, account.user, account.group)
				if err != nil {
					t.Fatal(err)
				}
				want := strings.ReplaceAll(string(template), "Group=kpbuild", "Group="+account.group)
				want = strings.ReplaceAll(want, "kpbuild", account.user)
				if string(got) != want {
					t.Errorf("user=%s group=%s\nwant:\n%s\ngot:\n%s", account.user, account.group, want, got)
				}
			}
		})
	}
}
