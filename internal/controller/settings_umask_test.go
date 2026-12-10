// 이 파일: settings.json 이 프로세스 umask 를 존중해 만들어지는지 하위 프로세스로 시험합니다.
//
// umask 는 프로세스 전체 값이라 같은 프로세스에서 바꾸면 병렬로 도는 다른 시험에 영향을 줍니다.
// 그래서 이 시험 바이너리를 하위 프로세스로 다시 실행해, 그 안에서만 umask 를 바꿉니다.
package controller

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// settingsUmaskEnv 가 설정되어 있으면 지금 프로세스는 하위 프로세스입니다 (값은 8진수 umask).
const settingsUmaskEnv = "KPCTL_TEST_SETTINGS_UMASK"

func TestSettingsFileRespectsUmask(t *testing.T) {
	if os.Getenv(settingsUmaskEnv) != "" {
		t.Skip("하위 프로세스에서는 부모 시험을 돌리지 않습니다")
	}
	cases := []struct {
		umask string
		want  os.FileMode
	}{
		{umask: "077", want: 0o600}, // 0640 을 요청해도 umask 가 그룹 읽기를 막습니다.
		{umask: "022", want: 0o640},
	}
	for _, tc := range cases {
		t.Run("umask_"+tc.umask, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSettingsFileUmaskChild$", "-test.v")
			cmd.Env = append(os.Environ(),
				settingsUmaskEnv+"="+tc.umask,
				"KPCTL_TEST_SETTINGS_WANT="+strconv.FormatUint(uint64(tc.want), 8),
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("하위 프로세스 실패: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "--- PASS: TestSettingsFileUmaskChild") {
				t.Fatalf("하위 프로세스에서 시험이 돌지 않았습니다:\n%s", out)
			}
		})
	}
}

// TestSettingsFileUmaskChild 는 하위 프로세스에서만 실제로 돕니다.
// umask 를 바꾼 뒤 설정을 저장하고 settings.json 권한을 확인합니다.
func TestSettingsFileUmaskChild(t *testing.T) {
	raw := os.Getenv(settingsUmaskEnv)
	if raw == "" {
		t.Skip("TestSettingsFileRespectsUmask 가 하위 프로세스로 실행합니다")
	}
	umask, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		t.Fatal(err)
	}
	want, err := strconv.ParseUint(os.Getenv("KPCTL_TEST_SETTINGS_WANT"), 8, 32)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Umask(int(umask))

	s := newAutoServer(t, AutoRollout{})
	callAPI(t, s, "POST", "/api/settings", `{"auto_enabled":false}`, 200)

	info, err := os.Stat(filepath.Join(s.cfg.DataDir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != os.FileMode(want) {
		t.Fatalf("umask %s 에서 settings.json 권한 = %o, 기대 %o", raw, got, want)
	}
}
