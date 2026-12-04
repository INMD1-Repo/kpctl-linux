// 이 파일: 에이전트와 빌더의 사전 점검에서 접속 실패와 점검 실패를 구분하는지 검증합니다.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallPreflightFailureResults(t *testing.T) {
	dir := t.TempDir()
	clientBundle, builderBundle := filepath.Join(dir, "client"), filepath.Join(dir, "builder")
	writeAgentTestBundle(t, clientBundle)
	writeBuilderBundles(t, builderBundle, "ubuntu")
	fakeSSH := `#!/bin/bash
case "${!#}" in
  'bash -s -- '*)
    cat >/dev/null
    if [[ $FAIL_STAGE = connect ]]; then echo 'connection refused' >&2; exit 255; fi
    printf 'hostname=debian-test\nuid=0\nsudo=ok\ndistro=debian\n'
    ;;
  'apt-get -o APT::Update::Error-Mode=any update')
    if [[ $FAIL_STAGE = disconnect ]]; then echo 'connection reset' >&2; exit 255; fi
    echo 'repository unavailable' >&2; exit 100
    ;;
  *) exit 126 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("KPCTL_SSH_KEY_DIR", filepath.Join(dir, "no-stored-keys"))
	for _, tc := range []struct{ stage, result, hostname, cause string }{
		{"connect", "접속 실패", "", "connection refused"},
		{"apt", "점검 실패", "debian-test", "repository unavailable"},
		{"disconnect", "접속 실패", "debian-test", "connection reset"},
	} {
		for _, role := range []string{"client", "builder"} {
			t.Run(role+"/"+tc.stage, func(t *testing.T) {
				t.Setenv("FAIL_STAGE", tc.stage)
				args := []string{"-check", "-ssh-key", key, "-controller-url", "https://controller.test", "-log-dir", t.TempDir()}
				var results []hostResult
				var err error
				if role == "client" {
					results, err = runAgentInstall(nil, append(args, "-bundle", clientBundle, "fixture"))
				} else {
					results, err = runBuilderInstall(nil, append(args, "-bundle", builderBundle, "fixture", "6.8.0-136-generic"))
				}
				if err == nil || len(results) != 1 {
					t.Fatalf("results=%+v err=%v", results, err)
				}
				r := results[0]
				if r.ok || r.result != tc.result || r.hostname != tc.hostname || !strings.Contains(r.note, tc.cause) {
					t.Fatalf("unexpected failure row: %+v", r)
				}
			})
		}
	}
}
