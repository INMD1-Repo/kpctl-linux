// 이 파일: 설치 묶음 kpatch 스크립트의 모듈 이름 추출이 mawk 에서도 동작하는지 보는 회귀 시험.
package remote

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// Debian 의 기본 awk 는 mawk 라서 GNU 확장인 \s 를 모릅니다. 상위 kpatch 0.9.11 의
// /^\s*\[/ 그대로면 모듈 이름이 빈 문자열이 되어 "failed to get module name" 으로 적용이 멈춥니다.
func TestBundledKpatchModuleNameAwk(t *testing.T) {
	data, err := os.ReadFile("../../deploy/kpatch/kpatch")
	if err != nil {
		t.Fatal(err)
	}
	progs := regexp.MustCompile(`awk '([^']*)'`).FindAllStringSubmatch(string(data), -1)
	if len(progs) == 0 {
		t.Fatal("kpatch 스크립트에서 awk 프로그램을 찾지 못했습니다")
	}
	// binutils 2.40 (Debian 12) readelf -p 출력: 재배치 안내 줄이 이름 앞에 옵니다.
	dump := "\nString dump of section '.gnu.linkonce.this_module':\n" +
		"  Note: This section has relocations against it, but these have NOT been applied to this dump.\n" +
		"  [    18]  kpctl_60ff8c134ab191c5b945b4e5_v4\n\n"
	ran := 0
	for _, awk := range []string{"mawk", "gawk", "busybox"} {
		bin, err := exec.LookPath(awk)
		if err != nil {
			continue
		}
		for _, p := range progs {
			if strings.Contains(p[1], `\s`) || strings.Contains(p[1], `\S`) {
				t.Fatalf("awk 프로그램에 GNU 전용 \\s 가 있습니다 (mawk 에서 실패): %s", p[1])
			}
			args := []string{p[1]}
			if awk == "busybox" {
				args = append([]string{"awk"}, args...)
			}
			cmd := exec.Command(bin, args...)
			cmd.Stdin = strings.NewReader(dump)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s: %v", awk, err)
			}
			if got := strings.TrimSpace(string(out)); got != "kpctl_60ff8c134ab191c5b945b4e5_v4" {
				t.Fatalf("%s 모듈 이름 = %q", awk, got)
			}
			ran++
		}
	}
	if ran == 0 {
		t.Skip("mawk/gawk/busybox 가 없어 실행 시험은 건너뜁니다")
	}
}
