// 이 파일: 부트스트랩 스크립트가 등록할 때 컨트롤러 이름을 /etc/hosts 에 고정하는지 시험합니다.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 생성한 스크립트에서 hosts 고정 부분만 잘라 KPCTL_ROOT 아래의 가짜 /etc/hosts 에 실행합니다.
func runBootstrapPin(t *testing.T, controllerURL, controllerIP string) string {
	t.Helper()
	for _, c := range []string{"bash", "getent", "awk"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skip(c + " 없음")
		}
	}
	script, err := bootstrapScript(controllerURL, "token", "", controllerIP)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(script, "\nURL=")
	from := strings.Index(script, "kpctl_pin_host() {")
	end := strings.Index(script, "# 부팅 직후")
	if start < 0 || from < 0 || end < from {
		t.Fatalf("스크립트 구조가 바뀜:\n%s", script)
	}
	vars := script[start:strings.Index(script, "\nif [ -w /var/log ]")]
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(root, "etc/hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n10.9.9.9 ctl.example.test # kpctl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+vars+"\n"+script[from:end])
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "KPCTL_ROOT=" + root}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("고정 실패: %v\n%s", err, out)
	}
	data, err := os.ReadFile(hosts)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBootstrapAlwaysPinsController(t *testing.T) {
	// IP 를 주면 이름이 풀리든 말든 그 IP 로 고정하고, 예전 kpctl 줄은 바꿈
	got := runBootstrapPin(t, "https://ctl.example.test:8443", "10.0.0.1")
	if !strings.Contains(got, "10.0.0.1 ctl.example.test # kpctl") || strings.Contains(got, "10.9.9.9") {
		t.Fatalf("IP 고정:\n%s", got)
	}
	// IP 가 없으면 지금 이름이 풀리는 주소(IPv4 우선)로 고정
	got = runBootstrapPin(t, "https://localhost:8443", "")
	if !strings.Contains(got, "127.0.0.1 localhost # kpctl") {
		t.Fatalf("이름 주소 고정:\n%s", got)
	}
	// URL 이 IP 면 고정할 이름이 없음
	got = runBootstrapPin(t, "https://10.0.0.1:8443", "10.0.0.1")
	if strings.Contains(got, "10.0.0.1") {
		t.Fatalf("IP URL 인데 고정함:\n%s", got)
	}
}
