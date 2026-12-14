// 이 파일: kpctl testvm setup 의 인자 확인, 모드 판정, 설정 조각, 시험 키 생성 회귀 시험.
package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/dhcp"
	"kpctl/internal/testvm"
)

// 시험 VM 은 한 대씩 운영자가 지정할 때만 준비합니다 (여러 대·DHCP 대상 없음).
func TestCmdTestVMRequiresOneExplicitGuest(t *testing.T) {
	t.Setenv("KPCTL_ENV", filepath.Join(t.TempDir(), "none.env"))
	for _, args := range [][]string{
		nil,
		{"install", "192.0.2.31"},
		{"setup"},
		{"setup", "192.0.2.31", "192.0.2.32"},
		{"setup", "-mode", "uefi", "192.0.2.31"},
		{"setup", "-from-dhcp"},
		{"setup", "-hosts-file", "hosts.txt"},
	} {
		if err := cmdTestVM(nil, args); err == nil {
			t.Errorf("%q 를 받아들였습니다", args)
		}
	}
}

func TestTestVMSetupDetectsAndVerifiesMode(t *testing.T) {
	const kernel = "6.8.0-85-generic"
	cases := []struct {
		mode, probe, want string
		ok                bool
	}{
		{"", kernel + " uefi on integrity off", "sb_on", true},
		{"", kernel + " uefi on none on", "sb_on", true},
		{"", kernel + " uefi off none off", "sb_off", true},
		{"", kernel + " bios off none off", "bios", true},
		{"", kernel + " uefi on none off", "", false},      // sb_on 인데 서명 강제 없음
		{"", kernel + " uefi unknown none off", "", false}, // 모드를 알 수 없으면 -mode 필요
		{"sb_off", kernel + " uefi on integrity off", "", false},
		{"bios", "6.8.0-90-generic bios off none off", "", false}, // 커널 불일치
	}
	for _, c := range cases {
		setup := testVMSetup{mode: c.mode, kernel: kernel}
		_, err := setup.verifyBoot(c.probe)
		if (err == nil) != c.ok || (c.ok && setup.mode != c.want) {
			t.Errorf("%q mode=%q: 결과 %q, %v", c.probe, c.mode, setup.mode, err)
		}
	}
}

func TestTestVMSetupEndpoint(t *testing.T) {
	cases := []struct {
		target string
		port   int
		host   string
		want   int
	}{
		{"192.0.2.31", 0, "192.0.2.31", 22},
		{"admin@192.0.2.31", 2222, "192.0.2.31", 2222},
		{"admin@[fd00::31]", 0, "fd00::31", 22},
		{"guest-31.lab", 0, "guest-31.lab", 22},
	}
	for _, c := range cases {
		setup := testVMSetup{target: c.target, ssh: &sshFlags{}}
		setup.ssh.ssh.Port = c.port
		if e := setup.endpoint(); e.Host != c.host || e.Port != c.want {
			t.Errorf("%s: %+v", c.target, e)
		}
	}
}

// 출력하는 조각은 컨트롤러 설정 test_vm 에 그대로 넣으면 같은 검증을 통과해야 합니다.
func TestTestVMSnippetIsValidControllerConfig(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := testVMSnippet("ubuntu", key, "6.8.0-85-generic", "sb_on", testvm.Endpoint{Host: "192.0.2.31", Port: 2222})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		TestVM testvm.Config `json:"test_vm"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	parsed.TestVM.Enabled = true
	if err := parsed.TestVM.Validate(); err != nil {
		t.Fatalf("조각이 컨트롤러 검증에 실패: %v\n%s", err, data)
	}
	if vm := parsed.TestVM.Fixed["6.8.0-85-generic"]["sb_on"]; vm.Host != "192.0.2.31" || vm.Port != 2222 || parsed.TestVM.SSHKey != key {
		t.Fatalf("조각 = %s", data)
	}
	if data, _ := testVMSnippet("ubuntu", key, "k", "bios", testvm.Endpoint{Host: "192.0.2.31", Port: 22}); strings.Contains(string(data), "port") {
		t.Errorf("기본 포트 22 는 생략합니다: %s", data)
	}
	for _, bad := range []testvm.Endpoint{{Host: "my vm", Port: 22}, {Host: "", Port: 22}} {
		if _, err := testVMSnippet("ubuntu", key, "k", "bios", bad); err == nil {
			t.Errorf("%+v 를 받아들였습니다", bad)
		}
	}
	if _, err := testVMSnippet("Bad User", key, "k", "bios", testvm.Endpoint{Host: "192.0.2.31", Port: 22}); err == nil {
		t.Error("잘못된 ssh_user 를 받아들였습니다")
	}
}

func TestEnsureTestVMKey(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen 없음")
	}
	key := filepath.Join(t.TempDir(), "testvm", "id_ed25519")
	created, err := ensureTestVMKey(key)
	if err != nil || !created {
		t.Fatalf("만들기: %v %v", created, err)
	}
	if info, err := os.Stat(key); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("개인키: %v %v", info, err)
	}
	if line, err := authorizedLine(key+".pub", "192.0.2.1"); err != nil || !strings.HasPrefix(line, `from="192.0.2.1",restrict ssh-ed25519 `) {
		t.Fatalf("authorized_keys 줄 = %q %v", line, err)
	}
	if created, err := ensureTestVMKey(key); err != nil || created {
		t.Fatalf("이미 있는 키를 다시 만들었습니다: %v %v", created, err)
	}
	if err := os.Remove(key + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureTestVMKey(key); err == nil || !strings.Contains(err.Error(), ".pub") {
		t.Fatalf("공개키 없음: %v", err)
	}
}

// 자동 등록은 시험 VM 으로 확인한 대상을 다시 시도하지 않습니다.
func TestSkipDoneSkipsTestVMGuests(t *testing.T) {
	targets := []dhcp.Lease{{MAC: "aa:01", IP: "10.0.0.31"}, {MAC: "aa:02", IP: "10.0.0.32"}}
	left := skipDone(targets, map[string]string{"aa:01": doneTestVM}, nil)
	if len(left) != 1 || left[0].MAC != "aa:02" {
		t.Fatalf("남은 대상 = %+v", left)
	}
}
