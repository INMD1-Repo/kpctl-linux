// 이 파일: remote 패키지의 시험 VM 게스트 준비(PrepareTestVMGuest)와 설치 거부 표시 회귀 시험.
package remote

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGuest 는 원격 명령을 기록하고 정해진 응답을 돌려주는 ssh·scp 입니다.
// sudo 는 sudo=ok|no, script 는 준비 스크립트(bash -s) 의 출력과 종료 코드입니다.
func fakeGuest(t *testing.T, uid, sudo, scriptOut string, scriptExit int) (*Session, string) {
	t.Helper()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "commands")
	ssh := `#!/bin/bash
cmd="${@: -1}"
printf '%s\n' "$cmd" >> ` + shq(logFile) + `
case "$cmd" in
  "id -u;"*) echo ` + uid + `; echo sudo=` + sudo + ` ;;
  mktemp*) echo /tmp/kpctl-testvm.abc123 ;;
  *"bash -s -- "*) cat > ` + shq(filepath.Join(dir, "stdin")) + `; printf '%s\n' ` + shq(scriptOut) + `; exit ` + string(rune('0'+scriptExit)) + ` ;;
esac
`
	scp := "#!/bin/bash\nprintf 'scp %s\\n' \"$*\" >> " + shq(logFile) + "\n"
	for name, body := range map[string]string{"ssh": ssh, "scp": scp} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &Session{SSH: &SSH{SSHBin: filepath.Join(dir, "ssh"), SCPBin: filepath.Join(dir, "scp")}, Target: "admin@192.0.2.31"}, dir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPrepareTestVMGuestSetup(t *testing.T) {
	kpatch := filepath.Join(t.TempDir(), "kpatch")
	if err := os.WriteFile(kpatch, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, dir := fakeGuest(t, "1000", "ok", "hostname=guest-31\nkernel=6.8.0-85-generic\nwarning=설치할 도구: kpatch\ndone=yes", 0)
	report, err := s.PrepareTestVMGuest(TestVMGuestOptions{
		User: "ubuntu", AuthorizedKey: "restrict ssh-ed25519 AAAA kpctl-testvm", KpatchFile: kpatch,
	})
	if err != nil {
		t.Fatalf("PrepareTestVMGuest: %v\n%s", err, s.Log.String())
	}
	if report.Hostname != "guest-31" || report.Kernel != "6.8.0-85-generic" || len(report.Problems) != 0 ||
		len(report.Warnings) != 1 || report.Warnings[0] != "설치할 도구: kpatch" {
		t.Fatalf("report = %+v", report)
	}
	commands := readFile(t, filepath.Join(dir, "commands"))
	for _, want := range []string{
		"scp ", kpatch + " admin@192.0.2.31:/tmp/kpctl-testvm.abc123/",
		"sudo -n bash -s -- 'setup' 'ubuntu' 'restrict ssh-ed25519 AAAA kpctl-testvm' '/tmp/kpctl-testvm.abc123/kpatch'",
		"sudo -n rm -rf -- '/tmp/kpctl-testvm.abc123'",
	} {
		if !strings.Contains(commands, want) {
			t.Errorf("원격 명령에 %q 없음:\n%s", want, commands)
		}
	}
	if got := readFile(t, filepath.Join(dir, "stdin")); got != testVMGuestScript {
		t.Error("준비 스크립트가 표준 입력으로 전달되지 않았습니다")
	}
}

// 점검만 할 때는 파일을 복사하지 않고, 문제가 있으면 오류가 아닌 Problems 로 돌려줍니다.
func TestPrepareTestVMGuestCheckOnlyReportsProblems(t *testing.T) {
	s, dir := fakeGuest(t, "0", "ok", "hostname=prod-01\nkernel=6.8.0-85-generic\nproblem=kpctl-agent 가 설치된 운영 호스트입니다\nproblem=라이브패치가 이미 올라가 있습니다 (kpctl_x)", 1)
	report, err := s.PrepareTestVMGuest(TestVMGuestOptions{User: "ubuntu", KpatchFile: "/nonexistent/kpatch", CheckOnly: true})
	if err != nil {
		t.Fatalf("PrepareTestVMGuest: %v", err)
	}
	if len(report.Problems) != 2 || !strings.Contains(report.Problems[0], "kpctl-agent") {
		t.Fatalf("problems = %v", report.Problems)
	}
	commands := readFile(t, filepath.Join(dir, "commands"))
	if strings.Contains(commands, "mktemp") || strings.Contains(commands, "scp") || strings.Contains(commands, "sudo -n bash") || strings.Contains(commands, "rm -rf") {
		t.Errorf("점검만 하는데 파일 복사·sudo 가 있었습니다:\n%s", commands)
	}
	if !strings.Contains(commands, "bash -s -- 'check' 'ubuntu' '' ''") {
		t.Errorf("점검 명령:\n%s", commands)
	}
}

func TestPrepareTestVMGuestRejectsWithoutSudoOrBadInput(t *testing.T) {
	s, dir := fakeGuest(t, "1000", "no", "", 0)
	report, err := s.PrepareTestVMGuest(TestVMGuestOptions{User: "ubuntu", CheckOnly: true})
	if err != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "sudo") {
		t.Fatalf("sudo 없음: %+v %v", report, err)
	}
	if strings.Contains(readFile(t, filepath.Join(dir, "commands")), "bash -s") {
		t.Error("sudo 가 없는데 스크립트를 실행했습니다")
	}
	for _, o := range []TestVMGuestOptions{
		{User: "Bad User", CheckOnly: true},
		{User: "ubuntu;rm", CheckOnly: true},
		{User: "ubuntu"}, // 설정에는 공개키가 필요
		{User: "ubuntu", AuthorizedKey: "ssh-ed25519 AAAA\nssh-rsa BBBB"},
	} {
		if _, err := s.PrepareTestVMGuest(o); err == nil {
			t.Errorf("%+v 를 받아들였습니다", o)
		}
	}
	// 스크립트가 끝까지 가지 않았는데 문제도 없으면 오류
	s, _ = fakeGuest(t, "0", "ok", "hostname=g\nkernel=k", 0)
	if _, err := s.PrepareTestVMGuest(TestVMGuestOptions{User: "ubuntu", AuthorizedKey: "ssh-ed25519 AAAA"}); err == nil {
		t.Error("done=yes 없이 성공했습니다")
	}
}

// 준비 스크립트를 로컬 bash 로 문법 검사하고, 점검 모드가 아무것도 바꾸지 않고 항목을 출력하는지 봅니다.
func TestTestVMGuestScriptCheckMode(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash 없음")
	}
	if out, err := exec.Command("bash", "-n", "-c", testVMGuestScript).CombinedOutput(); err != nil {
		t.Fatalf("문법 오류: %v\n%s", err, out)
	}
	out, err := exec.Command("bash", "-c", testVMGuestScript, "guest", "check", "nobody", "", "").CombinedOutput()
	report := parseTestVMGuest(string(out))
	if report.Hostname == "" || report.Kernel == "" {
		t.Fatalf("hostname·kernel 없음:\n%s", out)
	}
	// 이 시험 환경이 시험 VM 조건을 갖췄는지는 알 수 없지만, 실패라면 반드시 이유가 있어야 합니다.
	if (err != nil) != (len(report.Problems) > 0) {
		t.Fatalf("종료 %v 와 문제 %v 가 맞지 않습니다:\n%s", err, report.Problems, out)
	}
	if strings.Contains(string(out), "done=yes") {
		t.Fatal("점검 모드가 설정 단계까지 진행했습니다")
	}
}

// 시험 VM 으로 준비한 게스트에는 에이전트·빌더를 설치하지 않습니다 (자동 등록 포함).
func TestInstallationChecksRejectTestVMGuest(t *testing.T) {
	f := Facts{Sudo: "ok", TestVMGuest: "yes", Distro: "ubuntu", Kernel: "6.8.0-85-generic", Livepatch: "yes", Arch: "x86_64", Controller: "200"}
	for _, o := range []PreflightOptions{
		{ForInstall: true, Arch: "x86_64"},
		{ForBuilder: true, Arch: "x86_64", Series: []string{"noble"}},
	} {
		problems, _ := installationChecks(f, o)
		if !strings.Contains(strings.Join(problems, "\n"), "시험 VM") {
			t.Errorf("%+v: 시험 VM 을 거부하지 않았습니다: %v", o, problems)
		}
	}
	// 제거(uninstall) 점검은 막지 않습니다
	if problems, _ := installationChecks(f, PreflightOptions{}); len(problems) != 0 {
		t.Errorf("제거 점검: %v", problems)
	}
	f.TestVMGuest = "no"
	problems, _ := installationChecks(f, PreflightOptions{ForInstall: true, Arch: "x86_64"})
	if strings.Contains(strings.Join(problems, "\n"), "시험 VM") {
		t.Errorf("일반 호스트를 시험 VM 으로 봤습니다: %v", problems)
	}
}
