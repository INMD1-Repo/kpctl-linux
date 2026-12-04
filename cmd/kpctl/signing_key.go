// 이 파일: 모듈 서명 키를 생성하고 공개 인증서 지문을 표시합니다.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"kpctl/internal/model"
	"kpctl/internal/signingkey"
)

// 모듈 서명 키를 발급하고 운영자가 대조할 인증서 지문을 출력합니다.
func initSigningKey(args []string) error {
	fs := flag.NewFlagSet("signing init-key", flag.ContinueOnError)
	dir := fs.String("dir", "/etc/kpctl/signing", "컨트롤러 서비스 계정이 소유한 키 상위 디렉터리")
	fs.Usage = func() { fmt.Fprintln(fs.Output(), signingUsage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	id := fs.Arg(0)
	if fs.NArg() != 1 || !model.ValidSigningKeyID(id) {
		return fmt.Errorf("영숫자로 시작하는 키 ID 하나를 지정하세요 (영숫자·밑줄·하이픈, 최대 64자)")
	}
	if err := signingkey.Generate(*dir, id); err != nil {
		return err
	}
	cert := filepath.Join(*dir, id, "module.der")
	der, err := os.ReadFile(cert)
	if err != nil {
		return err
	}
	fmt.Printf("모듈 서명 키 %s 생성\n공개 인증서: %s\nDER SHA256: %x\n", id, cert, sha256.Sum256(der))
	return nil
}
