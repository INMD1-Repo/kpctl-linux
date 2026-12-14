// 이 파일: 원격 설치의 공통 SSH 옵션, 대상 목록, 설치 묶음을 준비합니다.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/remote"
)

type remoteFlags struct {
	*sshFlags
	bundleDir string
	parallel  int
	logDir    string
	// clientOnly: 빌드 서버·시험 VM 전용 키는 쓰지 않음 (에이전트 설치)
	clientOnly bool
}

const defaultParallelHosts = 5

func addRemoteFlags(fs *flag.FlagSet) *remoteFlags {
	r := &remoteFlags{sshFlags: addSSHFlags(fs)}
	fs.StringVar(&r.ssh.KeyFile, "ssh-key", os.Getenv("KPCTL_SSH_KEY"),
		"SSH 개인키 (기본: KPCTL_SSH_KEY = 컨트롤러 구축 때 만든 /etc/kpctl/ssh/id_ed25519)")
	fs.StringVar(&r.bundleDir, "bundle", defaultBundleDir(), "설치 묶음 디렉터리 (kpctl-agent, install-agent.sh 등)")
	fs.IntVar(&r.parallel, "parallel", defaultParallelHosts, "동시에 작업할 호스트 수")
	fs.StringVar(&r.logDir, "log-dir", "kpctl-install-logs", "호스트별 상세 로그를 저장할 디렉터리")
	return r
}

// 접속 옵션을 적용한 다음 SSH 키 파일을 열 수 있는지 확인합니다.
func (r *remoteFlags) prepareSSH() error {
	if err := r.build(); err != nil {
		return err
	}
	return checkReadable(r.ssh.KeyFile, "SSH 키")
}

// loginFor 는 target 에 로그인되는 (계정, 키) 조합을 고릅니다 (컨트롤러 키 → 저장한 관리자 키).
// 아무것도 안 되면 기본 설정을 돌려줘서, 점검 단계가 원래 오류 메시지를 보여 주게 합니다.
func (r *remoteFlags) loginFor(target string) *remote.SSH {
	keys := serverKeys() // 시험 VM 전용 키는 kpctl testvm setup 만 씀
	if r.clientOnly {
		keys = clientKeys()
	}
	if len(keys) == 0 {
		return &r.ssh
	}
	if login, state, _ := pickLoginWith(&r.ssh, target, keys); state == keyOK {
		if login.User != r.ssh.User || login.KeyFile != r.ssh.KeyFile {
			progress(target, "저장한 관리자 키로 접속: "+loginDesc(login))
		}
		return login
	}
	return &r.ssh
}

// defaultBundleDir: KPCTL_BUNDLE 환경 변수 → kpctl 실행 파일 옆 agent/ → /usr/local/share/kpctl/agent
func defaultBundleDir() string {
	if d := os.Getenv("KPCTL_BUNDLE"); d != "" {
		return d
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Join(filepath.Dir(exe), "agent")
		if _, err := os.Stat(d); err == nil {
			return d
		}
	}
	return "/usr/local/share/kpctl/agent"
}

// prepare 는 옵션을 정리하고 대상 호스트 목록과 설치 묶음을 돌려줍니다.
func (r *remoteFlags) prepare(fs *flag.FlagSet) ([]string, *remote.Bundle, error) {
	if r.parallel < 1 {
		r.parallel = 1
	}
	if err := r.prepareSSH(); err != nil {
		return nil, nil, err
	}
	targets, err := r.targets(fs)
	if err != nil {
		return nil, nil, err
	}

	b, err := remote.OpenBundle(r.bundleDir)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(r.logDir, 0o700); err != nil {
		return nil, nil, err
	}
	return targets, b, nil
}

func readHostsFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, strings.Fields(line)[0])
		}
	}
	return out, sc.Err()
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// 등록 그룹과 빌더의 토큰을 찾는 공통 디렉터리입니다.
func tokenDirectory() string {
	if dir := os.Getenv("KPCTL_TOKEN_DIR"); dir != "" {
		return dir
	}
	return "/etc/kpctl/tokens"
}

const minimumInstallTokenLength = 16

// 사람이 지정한 토큰 파일을 점검하고 앞뒤 공백을 제거합니다.
func readInstallToken(path, label string) (string, error) {
	if err := checkReadable(path, label); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if len(token) < minimumInstallTokenLength {
		return "", fmt.Errorf("%s이 너무 짧습니다 (%s)", label, path)
	}
	return token, nil
}
