// 이 파일: 관리자 SSH 키를 저장소에 추가하거나 조회하고 삭제합니다.
//
// 호스트에 이미 관리자 키(예: 서버를 만들 때 넣어 둔 키)가 들어 있다면, 그 개인키를 컨트롤러에 저장해 두면
// 컨트롤러 키를 따로 등록하지 않아도 kpctl install 과 자동 등록(autoenroll)이 그 키로 접속해 설치합니다.
//
//	저장 위치: /etc/kpctl/ssh/keys/<이름>      (KPCTL_SSH_KEY_DIR 로 바꿀 수 있음)
//	          /etc/kpctl/ssh/keys/<이름>.pub  (지문 확인용)
//	          /etc/kpctl/ssh/keys/<이름>.user (이 키로 접속할 계정. 없으면 KPCTL_SSH_USER)
//
// 무인으로 쓰므로 암호(passphrase)가 없는 키만 받습니다.
// 접속 순서: 컨트롤러 키(KPCTL_SSH_USER) → 저장한 키(계정별로 묶어 이름 순). 처음 로그인되는 조합으로 설치합니다 (pickLogin).
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"kpctl/internal/fsutil"
)

const keyStoreUsage = `사용법:
  kpctl ssh-key add [-name 이름] [-user 계정] <개인키 파일>...   관리자가 준 키를 컨트롤러에 저장
  kpctl ssh-key add [-user 계정] -home                          내 ~/.ssh 폴더의 개인키를 모두 저장
  kpctl ssh-key list                               저장한 키 목록 (지문)
  kpctl ssh-key remove <이름>...                    저장한 키 삭제

  저장한 키는 kpctl install, kpctl autoenroll 이 컨트롤러 키 다음으로 차례로 시도합니다.
  -user 는 그 키가 들어 있는 호스트 계정입니다 (예: root, ubuntu). 비우면 KPCTL_SSH_USER.
  -role builder 는 빌드 서버 전용 키로 표시합니다. 빌드 서버 키는 install-builder 만 쓰고,
  클라이언트 자동 설치(autoenroll)·에이전트 설치(install)에는 쓰지 않습니다 (빌드 서버에 에이전트가 깔리지 않도록).
  -role test 는 시험 VM 전용 키로 표시합니다. 시험 VM 키는 kpctl testvm setup 만 쓰고,
  에이전트 설치·자동 등록·빌더 설치에는 쓰지 않습니다 (시험 VM 은 수동으로만 설정).
  이미 저장한 키의 용도만 바꾸려면 같은 파일로 다시 add -role builder|client|test 하세요.
  root 가 아닌 계정이면 그 계정에 비밀번호 없는 sudo(NOPASSWD)가 있어야 설치할 수 있습니다.
  이미 저장한 키의 계정만 바꾸려면 같은 파일로 다시 add -user ... 하세요.
  암호가 걸린 키는 무인 설치에 쓸 수 없어 받지 않습니다.

옵션:`

// keyStoreDir 은 관리자 키를 저장하는 디렉터리입니다.
func keyStoreDir() string {
	if d := os.Getenv("KPCTL_SSH_KEY_DIR"); d != "" {
		return d
	}
	return "/etc/kpctl/ssh/keys"
}

// storedKeys 는 저장된 개인키 경로를 이름 순서로 돌려줍니다. 디렉터리가 없거나 읽을 수 없으면 빈 목록입니다.
func storedKeys() []string {
	entries, err := os.ReadDir(keyStoreDir())
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.Type().IsRegular() && !strings.HasSuffix(n, ".pub") && !strings.HasSuffix(n, ".user") && !strings.HasSuffix(n, ".role") && !strings.HasPrefix(n, ".") {
			out = append(out, filepath.Join(keyStoreDir(), n))
		}
	}
	sort.Strings(out)
	return out
}

// 등록·조회·삭제 요청을 저장소의 키 관리 작업으로 연결합니다.
func cmdKeyStore(action string, args []string) error {
	fs := newCommandFlagSet("ssh-key "+action, keyStoreUsage)
	name := fs.String("name", "", "저장할 이름 (파일 하나일 때만. 기본: 파일 이름)")
	loginUser := fs.String("user", "", "이 키로 접속할 호스트 계정 (예: root, ubuntu. 비우면 KPCTL_SSH_USER)")
	role := fs.String("role", "", "키 용도: client (클라이언트 설치용) | builder (빌드 서버 전용) | test (시험 VM 전용). 비우면 바꾸지 않음 (새 키는 client)")
	home := fs.Bool("home", false, "내 ~/.ssh 폴더의 개인키를 모두 저장 (sudo 로 실행하면 sudo 를 부른 사용자의 ~/.ssh)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch action {
	case "list":
		return keyStoreList()
	case "remove":
		return keyStoreRemove(fs.Args())
	}

	files := fs.Args()
	if *home {
		found, dir, err := homeKeys()
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return fmt.Errorf("%s 에 개인키가 없습니다", dir)
		}
		fmt.Printf("%s 에서 개인키 %d개를 찾았습니다\n", dir, len(found))
		files = append(files, found...)
	}
	if len(files) == 0 {
		return fmt.Errorf("저장할 개인키 파일을 주세요 (또는 -home). 자세히: kpctl ssh-key add -h")
	}
	if *loginUser != "" && !userRe.MatchString(*loginUser) {
		return fmt.Errorf("계정 이름이 이상합니다: %q", *loginUser)
	}
	if *role != "" && !validKeyRole(*role) {
		return fmt.Errorf("-role 은 client, builder, test 중 하나입니다: %q", *role)
	}
	if *name != "" && len(files) != 1 {
		return fmt.Errorf("-name 은 파일 하나에만 쓸 수 있습니다")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("root 권한이 필요합니다 (sudo kpctl ssh-key add ...)")
	}
	if err := os.MkdirAll(keyStoreDir(), 0o700); err != nil {
		return err
	}

	failed := 0
	for _, f := range files {
		n := *name
		if n == "" {
			n = filepath.Base(f)
		}
		if err := keyStoreAdd(f, n, *loginUser, *role); err != nil {
			fmt.Printf("[%s] 건너뜀: %v\n", f, err)
			failed++
		}
	}
	if keys := storedKeys(); len(keys) > 4 {
		fmt.Printf("주의: 저장한 키가 %d개입니다. sshd 는 보통 접속 한 번에 키 6개까지만 받으므로 쓰지 않는 키는 지우세요.\n", len(keys))
	}
	if failed > 0 {
		return fmt.Errorf("%d개 중 %d개를 저장하지 못했습니다", len(files), failed)
	}
	return nil
}

// keyStoreAdd 는 개인키 하나를 검사해서 저장소에 복사합니다. user 는 접속 계정 ("" 이면 KPCTL_SSH_USER), role 은 용도 ("" 이면 그대로).
func keyStoreAdd(src, name, user, role string) error {
	name = strings.TrimSuffix(name, ".pub")
	if !keyNameRe.MatchString(name) {
		return fmt.Errorf("이름은 영문, 숫자, . _ - 만 됩니다: %q", name)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if !looksLikePrivateKey(data) {
		return fmt.Errorf("개인키 파일이 아닙니다 (공개키 .pub 가 아니라 개인키를 주세요)")
	}
	pub, err := publicKeyOf(src)
	if err != nil {
		return err
	}

	dst := filepath.Join(keyStoreDir(), name)
	if old, err := os.ReadFile(dst); err == nil {
		if bytes.Equal(old, data) {
			if err := setKeyUser(dst, user); err != nil {
				return err
			}
			if err := setKeyRole(dst, role); err != nil {
				return err
			}
			fmt.Printf("[%s] 이미 저장됨: %s  계정 %s  용도 %s\n", src, name, showUser(keyUser(dst)), roleDesc(dst))
			return nil
		}
		return fmt.Errorf("같은 이름(%s)의 다른 키가 이미 있습니다. -name 으로 다른 이름을 주거나 먼저 remove 하세요", name)
	}
	for _, k := range append([]string{os.Getenv("KPCTL_SSH_KEY")}, storedKeys()...) {
		if k == "" {
			continue
		}
		if old, err := os.ReadFile(k); err == nil && bytes.Equal(old, data) {
			if k != os.Getenv("KPCTL_SSH_KEY") {
				if err := setKeyUser(k, user); err != nil {
					return err
				}
				if err := setKeyRole(k, role); err != nil {
					return err
				}
			}
			fmt.Printf("[%s] 이미 저장됨: %s\n", src, k)
			return nil
		}
	}

	// fsutil 의 임시 파일(.tmp-*)은 점으로 시작하므로, 쓰는 도중에도 storedKeys 가 키로 오인하지 않습니다.
	if err := fsutil.WriteFileAtomic(dst, data, 0o600); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(dst+".pub", []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	if err := setKeyUser(dst, user); err != nil {
		return err
	}
	if err := setKeyRole(dst, role); err != nil {
		return err
	}
	fmt.Printf("[%s] 저장: %s  %s  계정 %s  용도 %s\n", src, dst, fingerprint(dst+".pub"), showUser(user), roleDesc(dst))
	return nil
}

func keyStoreList() error {
	tw := newTable()
	fmt.Fprintln(tw, "이름\t용도\t접속 계정\t지문\t파일")
	if k := os.Getenv("KPCTL_SSH_KEY"); k != "" {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", "(컨트롤러 키)", "클라이언트", showUser(""), fingerprint(k+".pub"), k)
	}
	keys := storedKeys()
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", filepath.Base(k), roleDesc(k), showUser(keyUser(k)), fingerprint(k+".pub"), k)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(keys) == 0 {
		if _, err := os.ReadDir(keyStoreDir()); os.IsPermission(err) {
			return fmt.Errorf("%s 를 읽을 권한이 없습니다 (sudo kpctl ssh-key list)", keyStoreDir())
		}
		fmt.Println("(저장한 관리자 키 없음. kpctl ssh-key add <개인키> 로 저장)")
	}
	return nil
}

func keyStoreRemove(names []string) error {
	if len(names) == 0 {
		return fmt.Errorf("사용법: kpctl ssh-key remove <이름>...  (이름은 kpctl ssh-key list 로 확인)")
	}
	for _, n := range names {
		if !keyNameRe.MatchString(n) {
			return fmt.Errorf("이름이 이상합니다: %q", n)
		}
		p := filepath.Join(keyStoreDir(), n)
		if err := os.Remove(p); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("%s 라는 저장된 키가 없습니다 (kpctl ssh-key list 로 확인)", n)
			}
			return err
		}
		_ = os.Remove(p + ".pub")
		_ = os.Remove(p + ".user")
		_ = os.Remove(p + ".role")
		fmt.Printf("삭제: %s\n", n)
	}
	return nil
}
