// Automatic provisioning for controllers without an administrator-configured signer.
package controller

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"kpctl/internal/signingkey"
)

const managedSigningID = "kpctl-managed"

func (s *Server) configureManagedSigning() error {
	if !s.cfg.AutoSigningKey || s.cfg.Signing != nil || len(s.cfg.SignCommand) != 0 {
		return nil
	}
	parent, err := filepath.Abs(filepath.Join(s.cfg.DataDir, "signing"))
	if err != nil {
		return err
	}
	if err := os.Mkdir(parent, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := checkSigningPath(parent, true); err != nil {
		return err
	}
	dir := filepath.Join(parent, managedSigningID)
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		var pinned bool
		s.store.View(func(st *State) { pinned = st.SigningCertSHA256[managedSigningID] != "" })
		if pinned {
			return fmt.Errorf("%s 키가 없습니다. 기존 키 쌍을 백업에서 복원하세요", managedSigningID)
		}
		if err := signingkey.Generate(parent, managedSigningID); err != nil {
			return err
		}
	}
	if err := checkSigningPath(dir, true); err != nil {
		return err
	}
	key, cert := filepath.Join(dir, "module.priv"), filepath.Join(dir, "module.der")
	if err := verifyManagedPair(key, cert); err != nil {
		return err
	}
	// Keep the parsed config reusable across restarts. initSigning persists and
	// checks the DER fingerprint before any authenticated report can receive it.
	cfg := *s.cfg
	cfg.SignCommand = nil
	cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{{
		ID: managedSigningID, Active: true, Cert: cert,
		SignCommand: []string{managedModuleSigner(), "sha256", key, cert, "{module}"},
	}}}
	s.cfg = &cfg
	return nil
}

func checkSigningPath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 ||
		directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return fmt.Errorf("%s의 서비스 계정 전용 소유권·권한·파일 형식을 확인하세요", path)
	}
	return nil
}

func verifyManagedPair(keyPath, certPath string) error {
	for _, path := range []string{keyPath, certPath} {
		if err := checkSigningPath(path, false); err != nil {
			return err
		}
	}
	der, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("관리 서명 인증서 DER 해석 실패")
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block != nil && block.Type == "RSA PRIVATE KEY" {
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); err == nil && ok && pub.Equal(&key.PublicKey) {
			return nil
		}
	}
	return fmt.Errorf("관리 서명 개인키와 공개 인증서가 일치하지 않습니다")
}

// sign-file and kmodsign operate on the module bytes independently of its target ABI.
func managedModuleSigner() string {
	for _, pattern := range []string{"/usr/bin/kmodsign", "/usr/lib/linux-kbuild-*/scripts/sign-file",
		"/usr/src/linux-headers-*/scripts/sign-file", "/usr/src/kernels/*/scripts/sign-file"} {
		matches, _ := filepath.Glob(pattern)
		for i := len(matches) - 1; i >= 0; i-- {
			if info, err := os.Stat(matches[i]); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
				return matches[i]
			}
		}
	}
	return "/usr/bin/kmodsign"
}
