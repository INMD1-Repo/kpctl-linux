// 이 파일: 원격 설치 임시 디렉터리를 만들고 비밀 파일을 전달한 뒤 정리합니다.
package remote

import (
	"fmt"
	"regexp"
	"strings"
)

var tempSuffix = regexp.MustCompile(`^[A-Za-z0-9]{6}$`)

func (s *Session) makeRemoteTempDir(prefix string) (string, error) {
	out, err := s.run("mktemp -d "+shq(prefix+"XXXXXX"), "")
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(out)
	suffix, ok := strings.CutPrefix(dir, prefix)
	if !ok || !tempSuffix.MatchString(suffix) {
		return "", fmt.Errorf("임시 디렉터리 이름이 이상합니다: %q", dir)
	}
	return dir, nil
}

func (s *Session) removeRemoteTempDir(dir string) error {
	if _, err := s.run(s.sudo()+"rm -rf -- "+shq(dir), ""); err != nil {
		return fmt.Errorf("임시 디렉터리 %s 삭제 실패: %w", dir, err)
	}
	return nil
}

// 토큰은 명령줄과 설치 로그에 남지 않도록 표준 입력으로만 보냅니다.
func (s *Session) writeRemoteSecret(path, content string) error {
	_, err := s.run("umask 077; cat > "+shq(path), content)
	return err
}
