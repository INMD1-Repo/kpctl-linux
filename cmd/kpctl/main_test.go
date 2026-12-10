// 이 파일: CLI 테스트에 임시 SSH 키 저장소를 제공합니다.
package main

import (
	"os"
	"testing"
)

// TestMain 은 시험이 호스트의 /etc/kpctl/ssh/keys 같은 운영 키 저장소를 읽지 않게 막습니다.
// 키 저장소가 필요한 시험은 t.Setenv("KPCTL_SSH_KEY_DIR", ...) 로 따로 지정합니다.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kpctl-test-keys-")
	if err != nil {
		panic(err)
	}
	os.Setenv("KPCTL_SSH_KEY_DIR", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestRunsLocally(t *testing.T) {
	cases := map[string]struct {
		args []string
		want bool
	}{
		"update":           {[]string{"update", "-check"}, true},
		"signing init-key": {[]string{"signing", "init-key", "prod"}, true},
		"signing list":     {[]string{"signing", "list"}, false},
		"signing 만":        {[]string{"signing"}, false},
		"status":           {[]string{"status"}, false},
		"없음":               {nil, false},
	}
	for name, c := range cases {
		if got := runsLocally(c.args); got != c.want {
			t.Errorf("%s: runsLocally(%q) = %v, want %v", name, c.args, got, c.want)
		}
	}
}
