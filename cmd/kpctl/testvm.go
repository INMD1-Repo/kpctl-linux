// 이 파일: kpctl testvm setup — 지정한 SSH 접속으로 고정 시험 VM 게스트를 준비하고 test_vm.fixed 설정 조각을 출력합니다.
//
// 시험 VM 설정은 수동으로만 합니다: 한 번에 운영자가 지정한 게스트 한 대만 다루고(-hosts-file·-from-dhcp·질문형 없음),
// 컨트롤러 설정(test_vm)은 바꾸지 않습니다. 출력한 조각을 운영자가 controller.json 에 직접 넣습니다.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/remote"
	"kpctl/internal/testvm"
)

const testVMUsage = `사용법: kpctl testvm setup [옵션] <호스트>

  지정한 SSH 접속(-ssh-user, -ssh-key, -ssh-port, -ssh-opt)으로 게스트에 들어가
  점검 → 시험 계정·공개키·비밀번호 없는 sudo → kpatch·mokutil 설치 → 커널 고정 을 하고,
  컨트롤러가 시험 때 쓰는 접속(시험 계정 + -test-key, 같은 포트)으로 부팅 상태를 다시 확인합니다.

  시험 VM 설정은 수동으로만 합니다:
    - 운영자가 지정한 게스트 한 대에만 동작합니다 (-hosts-file·-from-dhcp·질문형·자동 등록 없음).
    - 컨트롤러 설정(test_vm)은 바꾸지 않습니다. 마지막에 출력하는 test_vm.fixed 조각을
      /etc/kpctl/controller.json 에 직접 넣고 컨트롤러를 재시작하세요.
    - 준비한 게스트에는 /etc/kpctl/testvm-guest 를 남깁니다. 에이전트·빌더 설치와 자동 등록은 이 게스트를 건너뜁니다.

  게스트는 시험할 커널로 부팅한 깨끗한 VM 이어야 합니다 (에이전트·다른 라이브패치 없음).
  -test-key 가 없으면 만들고, kpctl 계정이 있으면 컨트롤러가 읽도록 그 계정 소유로 둡니다.

  예) kpctl testvm setup -check -ssh-user admin 192.0.2.31          점검만 (게스트·컨트롤러 변경 없음)
      kpctl testvm setup -mode sb_on -ssh-user admin 192.0.2.31     sb_on 게스트 준비

옵션:`

const (
	defaultTestVMKey  = "/etc/kpctl/testvm/id_ed25519"
	testVMVerifyLimit = time.Minute
)

func cmdTestVM(_ *client.Client, args []string) error {
	if len(args) < 1 || args[0] != "setup" {
		return fmt.Errorf("사용법: kpctl testvm setup [옵션] <호스트>  (자세히: kpctl testvm setup -h)")
	}
	_ = loadEnvFile() // 접속 정보 없이 실행하므로 SSH 기본값(KPCTL_SSH_*)만 여기서 읽습니다
	fs := newCommandFlagSet("testvm setup", testVMUsage)
	sf := addSSHConnFlags(fs)
	fs.StringVar(&sf.ssh.KeyFile, "ssh-key", os.Getenv("KPCTL_SSH_KEY"), "게스트에 관리자로 접속할 SSH 개인키 (기본: KPCTL_SSH_KEY)")
	mode := fs.String("mode", "", "게스트 펌웨어 모드 sb_on|sb_off|bios (비우면 게스트에서 확인한 값)")
	kernel := fs.String("kernel", "", "시험할 커널 (비우면 게스트의 uname -r)")
	testUser := fs.String("test-user", "ubuntu", "컨트롤러가 시험에 쓸 게스트 계정 = test_vm.ssh_user (없으면 만듦)")
	testKey := fs.String("test-key", defaultTestVMKey, "컨트롤러가 시험에 쓸 개인키 = test_vm.ssh_key (공개키는 같은 이름 + .pub)")
	from := fs.String("from", os.Getenv("KPCTL_SSH_FROM"), "시험 키를 쓸 수 있는 접속 출발지 IP (기본: KPCTL_SSH_FROM)")
	checkOnly := fs.Bool("check", false, "점검만 진행 (게스트와 로컬 키를 바꾸지 않음)")
	bundleDir := fs.String("bundle", defaultBundleDir(), "저장소에 kpatch 패키지가 없을 때 쓸 kpatch 가 든 설치 묶음 디렉터리")
	logDir := fs.String("log-dir", "kpctl-install-logs", "상세 로그를 저장할 디렉터리")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 || strings.HasPrefix(fs.Arg(0), "-") {
		return fmt.Errorf("게스트를 한 대만 지정하세요 (옵션은 호스트보다 앞에): kpctl testvm setup [옵션] <호스트>")
	}
	if *mode != "" && *mode != "sb_on" && *mode != "sb_off" && *mode != "bios" {
		return fmt.Errorf("-mode 는 sb_on, sb_off, bios 중 하나입니다: %q", *mode)
	}
	if err := sf.build(); err != nil {
		return err
	}
	if err := checkReadable(sf.ssh.KeyFile, "SSH 키"); err != nil {
		return err
	}
	if err := os.MkdirAll(*logDir, 0o700); err != nil {
		return err
	}
	setup := testVMSetup{
		target: fs.Arg(0), mode: *mode, kernel: *kernel, user: *testUser, key: *testKey, from: *from,
		checkOnly: *checkOnly, kpatch: filepath.Join(*bundleDir, "kpatch"), ssh: sf,
	}
	return setup.run(*logDir)
}

type testVMSetup struct {
	target, mode, kernel, user, key, from string
	checkOnly                             bool
	kpatch                                string
	ssh                                   *sshFlags
}

// run 은 게스트를 점검·준비하고, 컨트롤러와 같은 접속으로 확인한 뒤 설정 조각을 출력합니다.
func (t *testVMSetup) run(logDir string) error {
	authorized := ""
	if !t.checkOnly {
		created, err := ensureTestVMKey(t.key)
		if err != nil {
			return err
		}
		if created {
			progress(t.target, "시험 키를 만들었습니다: "+t.key)
		}
		if authorized, err = authorizedLine(t.key+".pub", t.from); err != nil {
			return err
		}
	} else if _, err := os.Stat(t.key); err != nil {
		progress(t.target, fmt.Sprintf("참고: 시험 키 %s 가 없습니다 (설정할 때 만듭니다)", t.key))
	}

	session := &remote.Session{SSH: t.adminLogin(), Target: t.target, OnStep: progress}
	defer func() { progress(t.target, "상세 로그: "+saveLog(logDir, t.target, "testvm", session)) }()
	report, err := session.PrepareTestVMGuest(remote.TestVMGuestOptions{
		User: t.user, AuthorizedKey: authorized, KpatchFile: t.kpatch, CheckOnly: t.checkOnly,
	})
	printHostWarnings(t.target, report.Warnings)
	if err != nil {
		return err
	}
	if len(report.Problems) > 0 {
		return fmt.Errorf("시험 VM 점검 실패 (게스트를 바꾸지 않았습니다):\n  %s", strings.Join(report.Problems, "\n  "))
	}
	if t.kernel == "" {
		t.kernel = report.Kernel
	}

	if t.checkOnly {
		// 아직 시험 계정이 없을 수 있으므로 관리자 접속으로 부팅 상태만 봅니다.
		out, err := session.SSH.Run(t.target, testvm.BootProbe(t.kernel), "")
		if err != nil {
			return fmt.Errorf("부팅 상태 확인: %w", err)
		}
		if state, perr := testvm.ParseBoot(out); perr == nil && state.Firmware == "uefi" && state.SecureBoot == "unknown" {
			// mokutil 이 아직 없으면 Secure Boot 상태를 모릅니다. 준비 단계가 mokutil 을 설치한 뒤 확인합니다.
			fmt.Printf("\n점검 통과: %s (%s) 커널 %s, UEFI (Secure Boot 상태는 mokutil 설치 뒤 준비 단계에서 확인). 준비하려면 -check 없이 다시 실행하세요\n", t.target, report.Hostname, t.kernel)
			return nil
		}
		state, err := t.verifyBoot(out)
		if err != nil {
			return err
		}
		fmt.Printf("\n점검 통과: %s (%s) 커널 %s 모드 %s. 준비하려면 -check 없이 다시 실행하세요\n", t.target, report.Hostname, t.kernel, state.Mode())
		return nil
	}

	endpoint := t.endpoint()
	progress(t.target, fmt.Sprintf("컨트롤러와 같은 접속으로 확인 (%s@%s, 키 %s)", t.user, net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port)), t.key))
	if err := t.verifyAsController(endpoint); err != nil {
		hint := ""
		if len(t.ssh.opts) > 0 {
			hint = "\n  컨트롤러는 -ssh-opt(ProxyJump 등)를 쓰지 않고 게스트에 직접 접속합니다"
		}
		return fmt.Errorf("게스트는 준비했지만 컨트롤러 접속으로 확인하지 못했습니다: %w%s", err, hint)
	}
	snippet, err := testVMSnippet(t.user, t.key, t.kernel, t.mode, endpoint)
	if err != nil {
		return err
	}
	fmt.Printf("\n시험 VM 준비 완료: %s (%s) 커널 %s 모드 %s\n", t.target, report.Hostname, t.kernel, t.mode)
	fmt.Println("\n컨트롤러 설정은 자동으로 바꾸지 않습니다. 아래를 /etc/kpctl/controller.json 의 test_vm 에 직접 합치고")
	fmt.Println("(같은 커널의 다른 모드가 있으면 fixed 안에 함께 두세요) 컨트롤러를 재시작하세요:")
	fmt.Printf("\n%s\n\n", snippet)
	fmt.Println("  sudo systemctl restart kpctl-controller")
	fmt.Println("시험을 승인 조건으로 쓰려면 test_vm.enabled 도 직접 true 로 바꾸세요.")
	return nil
}

// adminLogin 은 게스트에 관리자로 들어갈 (계정, 키) 를 고릅니다: 지정한 접속(-ssh-user·-ssh-key) → 시험 VM 전용 저장 키
// (kpctl ssh-key add -role test). 클라이언트·빌드 서버 키는 쓰지 않습니다. 아무것도 안 되면 지정한 접속으로 원래 오류를 보입니다.
func (t *testVMSetup) adminLogin() *remote.SSH {
	keys := testVMKeys()
	if len(keys) == 0 {
		return &t.ssh.ssh
	}
	if login, state, _ := pickLoginWith(&t.ssh.ssh, t.target, keys); state == keyOK {
		if login.User != t.ssh.ssh.User || login.KeyFile != t.ssh.ssh.KeyFile {
			progress(t.target, "저장한 시험 VM 키로 접속: "+loginDesc(login))
		}
		return login
	}
	return &t.ssh.ssh
}

// verifyBoot 는 -mode 가 없으면 게스트에서 읽은 모드로 같은 기준(testvm.VerifyBoot)을 적용합니다.
func (t *testVMSetup) verifyBoot(out string) (testvm.BootState, error) {
	state, err := testvm.ParseBoot(out)
	if err != nil {
		return state, err
	}
	if t.mode == "" {
		if t.mode = state.Mode(); t.mode == "" {
			return state, fmt.Errorf("게스트 펌웨어(%s)·Secure Boot(%s) 상태를 알 수 없습니다. 확인한 뒤 -mode 로 지정하세요", state.Firmware, state.SecureBoot)
		}
	}
	return testvm.VerifyBoot(out, t.kernel, t.mode)
}

// endpoint 는 test_vm.fixed 에 넣을 접속 주소입니다. user@ 를 떼고, 포트는 -ssh-port (없으면 22) 입니다.
func (t *testVMSetup) endpoint() testvm.Endpoint {
	host := t.target
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	port := t.ssh.ssh.Port
	if port == 0 {
		port = 22
	}
	return testvm.Endpoint{Host: host, Port: port}
}

// verifyAsController 는 컨트롤러의 시험 접속(testvm.SSHRunner)으로 부팅 상태·sudo·kpatch 를 확인합니다.
func (t *testVMSetup) verifyAsController(e testvm.Endpoint) error {
	runner := testvm.SSHRunner{Config: testvm.Config{SSHUser: t.user, SSHKey: t.key, TestTimeout: testVMVerifyLimit.String()}}
	ctx, cancel := context.WithTimeout(context.Background(), testVMVerifyLimit)
	defer cancel()
	out, err := runner.Run(ctx, e, testvm.BootProbe(t.kernel), "")
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	if _, err := t.verifyBoot(out); err != nil {
		return err
	}
	out, err = runner.Run(ctx, e, "sudo -n sh -s", "command -v kpatch >/dev/null && echo kpatch=ok\n")
	if err != nil || !strings.Contains(out, "kpatch=ok") {
		return fmt.Errorf("시험 계정의 sudo -n 또는 kpatch 확인 실패: %v %s", err, strings.TrimSpace(out))
	}
	return nil
}

// testVMSnippet 은 운영자가 controller.json 에 직접 넣을 test_vm 조각을 만듭니다. 설정 파일은 바꾸지 않습니다.
// 컨트롤러와 같은 검증(testvm.Config.Validate)을 통과한 조각만 돌려줍니다.
func testVMSnippet(sshUser, sshKey, kernel, mode string, e testvm.Endpoint) ([]byte, error) {
	vm := testvm.FixedVM{Host: e.Host}
	if e.Port != 22 {
		vm.Port = e.Port
	}
	fixed := map[string]map[string]testvm.FixedVM{kernel: {mode: vm}}
	cfg := testvm.Config{SSHUser: sshUser, SSHKey: sshKey, Fixed: fixed}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("test_vm.fixed 에 넣을 수 없는 값입니다 (게스트는 IP 나 호스트 이름으로 지정하세요): %w", err)
	}
	return json.MarshalIndent(map[string]any{"test_vm": map[string]any{
		"ssh_user": sshUser,
		"ssh_key":  sshKey,
		"fixed":    fixed,
	}}, "", "  ")
}

// ensureTestVMKey 는 시험 키가 없으면 만듭니다. 컨트롤러 서비스(kpctl 계정)가 읽을 수 있도록 그 계정 소유로 둡니다.
func ensureTestVMKey(path string) (created bool, err error) {
	if _, err := os.Stat(path); err == nil {
		if err := checkReadable(path, "시험 키"); err != nil {
			return false, err
		}
		if _, err := os.Stat(path + ".pub"); err != nil {
			return false, fmt.Errorf("시험 키 %s 의 공개키 %s.pub 가 없습니다 (ssh-keygen -y -f %s > %s.pub)", path, path, path, path)
		}
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	dir := filepath.Dir(path)
	owned := []string{path, path + ".pub"}
	if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
		owned = append(owned, dir) // 이미 있던 디렉터리(/etc/kpctl 등)의 소유자는 바꾸지 않습니다
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("시험 키 디렉터리 %s: %w (sudo kpctl ... 로 실행하세요)", dir, err)
	}
	out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kpctl-testvm", "-f", path).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("시험 키 만들기 실패: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if os.Geteuid() == 0 {
		if u, lookupErr := user.Lookup("kpctl"); lookupErr == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			for _, p := range owned {
				if err := os.Chown(p, uid, gid); err != nil {
					return true, fmt.Errorf("시험 키 소유자 변경 %s: %w", p, err)
				}
			}
		}
	}
	return true, nil
}
