// 이 파일: SSH 키 파일을 검사하고 키의 용도와 접속 계정을 보관합니다.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"

	"kpctl/internal/fsutil"
)

var (
	keyNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	userRe    = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*$`)
)

// keyUser 는 저장한 키의 접속 계정입니다. 정하지 않았으면 "".
func keyUser(keyPath string) string {
	data, err := os.ReadFile(keyPath + ".user")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// setKeyUser 는 접속 계정을 기록합니다. user 가 "" 이면 바꾸지 않습니다.
func setKeyUser(keyPath, user string) error {
	if user == "" {
		return nil
	}
	return fsutil.WriteFileAtomic(keyPath+".user", []byte(user+"\n"), 0o644)
}

// 저장한 키의 용도 (<키>.role). 파일이 없으면 client.
const (
	keyRoleClient  = "client"
	keyRoleBuilder = "builder"
	keyRoleTest    = "test" // 시험 VM 전용: kpctl testvm setup 만 씀
)

// validKeyRole 은 ssh-key add -role 로 줄 수 있는 용도인지 봅니다.
func validKeyRole(role string) bool {
	return role == keyRoleClient || role == keyRoleBuilder || role == keyRoleTest
}

// keyRole 은 저장한 키의 용도입니다 (client | builder | test).
func keyRole(keyPath string) string {
	data, err := os.ReadFile(keyPath + ".role")
	if err == nil {
		if role := strings.TrimSpace(string(data)); role == keyRoleBuilder || role == keyRoleTest {
			return role
		}
	}
	return keyRoleClient
}

// setKeyRole 은 용도를 기록합니다. role 이 "" 이면 바꾸지 않습니다.
func setKeyRole(keyPath, role string) error {
	switch role {
	case "":
		return nil
	case keyRoleBuilder, keyRoleTest:
		return fsutil.WriteFileAtomic(keyPath+".role", []byte(role+"\n"), 0o644)
	default:
		if err := os.Remove(keyPath + ".role"); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
}

// keysWithRole 은 저장한 키 중 roles 에 든 용도의 키입니다 (이름 순).
func keysWithRole(roles ...string) []string {
	var out []string
	for _, k := range storedKeys() {
		for _, role := range roles {
			if keyRole(k) == role {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// clientKeys 는 저장한 키 중 클라이언트 설치에 쓸 키입니다 (빌드 서버·시험 VM 전용 키 제외).
func clientKeys() []string { return keysWithRole(keyRoleClient) }

// serverKeys 는 빌더 설치·에이전트 제거·빌더 갱신에 쓸 키입니다 (시험 VM 전용 키 제외).
func serverKeys() []string { return keysWithRole(keyRoleClient, keyRoleBuilder) }

// testVMKeys 는 시험 VM 전용 키입니다. kpctl testvm setup 만 컨트롤러 키 다음으로 시도합니다.
func testVMKeys() []string { return keysWithRole(keyRoleTest) }

func roleDesc(keyPath string) string {
	switch keyRole(keyPath) {
	case keyRoleBuilder:
		return "빌드 서버"
	case keyRoleTest:
		return "시험 VM"
	}
	return "클라이언트"
}

// homeKeys 는 ~/.ssh 의 개인키 파일을 찾습니다. sudo 로 실행했으면 sudo 를 부른 사용자의 홈을 봅니다.
func homeKeys() ([]string, string, error) {
	home, err := os.UserHomeDir()
	if su := os.Getenv("SUDO_USER"); su != "" && su != "root" {
		if u, e := user.Lookup(su); e == nil {
			home, err = u.HomeDir, nil
		}
	}
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(home, ".ssh")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, dir, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if !e.Type().IsRegular() || strings.HasSuffix(n, ".pub") || strings.HasPrefix(n, "known_hosts") ||
			n == "authorized_keys" || n == "config" {
			continue
		}
		p := filepath.Join(dir, n)
		if data, err := os.ReadFile(p); err == nil && looksLikePrivateKey(data) {
			out = append(out, p)
		}
	}
	return out, dir, nil
}

// looksLikePrivateKey 는 PEM 머리글로 개인키인지 봅니다 (OpenSSH, RSA, EC 등).
func looksLikePrivateKey(data []byte) bool {
	head := string(data)
	if len(head) > 100 {
		head = head[:100]
	}
	return strings.Contains(head, "-----BEGIN ") && strings.Contains(head, "PRIVATE KEY-----")
}

// publicKeyOf 는 개인키에서 공개키를 뽑습니다. 암호가 걸린 키는 빈 암호로 열리지 않아 실패합니다.
func publicKeyOf(path string) (string, error) {
	out, err := exec.Command("ssh-keygen", "-y", "-P", "", "-f", path).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "passphrase") || strings.Contains(msg, "incorrect") {
			return "", fmt.Errorf("암호(passphrase)가 걸린 키라 무인 설치에 쓸 수 없습니다")
		}
		return "", fmt.Errorf("키를 읽지 못했습니다: %s", msg)
	}
	return strings.TrimSpace(string(out)), nil
}

func fingerprint(pubFile string) string {
	out, err := exec.Command("ssh-keygen", "-l", "-f", pubFile).Output()
	if err != nil {
		return "-"
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return "-"
	}
	return f[1]
}

// showUser 는 접속 계정을 보여 줄 문자열입니다 ("" → KPCTL_SSH_USER 값).
func showUser(u string) string {
	if u != "" {
		return u
	}
	if d := os.Getenv("KPCTL_SSH_USER"); d != "" {
		return d + " (기본)"
	}
	return "(ssh 기본)"
}
