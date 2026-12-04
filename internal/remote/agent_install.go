// 이 파일: 에이전트 설치 묶음과 등록 토큰을 전송하고 설치·제거 스크립트를 실행합니다.
package remote

import (
	"fmt"
	"os"
	"strings"
)

// InstallOptions는 원격 에이전트가 컨트롤러에 등록할 때 필요한 URL·토큰·CA 파일을 담습니다.
type InstallOptions struct {
	ControllerURL string // 에이전트가 접속할 컨트롤러 주소
	EnrollToken   string
	CAFile        string // 로컬 CA 인증서 파일 (선택)
}

// Install 은 파일을 임시 디렉터리에 복사하고 install-agent.sh 를 실행합니다.
// Preflight 를 먼저 불러야 합니다 (sudo 여부를 알아야 하므로).
//
// 등록 토큰은 명령줄에 넣지 않고(원격 ps 에 보이므로) 표준 입력으로 0600 파일에 쓴 뒤 경로만 넘깁니다.
func (s *Session) Install(b *Bundle, o InstallOptions) (err error) {
	s.step("임시 디렉터리 만들기")
	out, err := s.run("mktemp -d /tmp/kpctl-install.XXXXXX", "")
	if err != nil {
		return err
	}
	dir := strings.TrimSpace(out)
	if !strings.HasPrefix(dir, "/tmp/kpctl-install.") {
		return fmt.Errorf("임시 디렉터리 이름이 이상합니다: %q", dir)
	}
	defer func() {
		// 성공하든 실패하든 임시 파일(토큰 포함)은 지움
		if _, cerr := s.run(s.sudo()+"rm -rf "+shq(dir), ""); cerr != nil && err == nil {
			err = fmt.Errorf("임시 디렉터리 %s 삭제 실패 (토큰 파일이 남아 있을 수 있음): %w", dir, cerr)
		}
	}()

	s.step("파일 복사")
	files := []string{}
	for _, f := range bundleFiles {
		files = append(files, b.Path(f))
	}
	for _, f := range bundleOptionalFiles {
		if _, err := os.Stat(b.Path(f)); err == nil {
			files = append(files, b.Path(f))
		}
	}
	if o.CAFile != "" {
		if _, err := os.Stat(o.CAFile); err != nil {
			return fmt.Errorf("CA 파일: %w", err)
		}
		// 원래 파일 이름 그대로 복사되고, 설치 스크립트가 /etc/kpctl/ca.crt 로 설치합니다
		files = append(files, o.CAFile)
	}
	fmt.Fprintf(&s.Log, "$ scp %s → %s\n", strings.Join(files, " "), dir)
	if err := s.SSH.Copy(s.Target, files, dir); err != nil {
		return err
	}

	s.step("등록 토큰 전달")
	if _, err := s.run("umask 077; cat > "+shq(dir+"/enroll-token"), o.EnrollToken); err != nil {
		return err
	}

	if err := s.pinControllerHost(o.ControllerURL); err != nil {
		return err
	}

	s.step("설치 스크립트 실행 (apt 설치 포함, 몇 분 걸릴 수 있음)")
	cmd := s.sudo() + "bash " + shq(dir+"/install-agent.sh") + " " + shq(o.ControllerURL) + " " + shq("@"+dir+"/enroll-token")
	if o.CAFile != "" {
		cmd += " " + shq(dir+"/"+baseName(o.CAFile))
	}
	_, err = s.run(cmd, "")
	return err
}

// Uninstall 은 uninstall-agent.sh 를 표준 입력으로 보내 실행합니다 (파일 복사 불필요).
// removePatches 가 false 면 이미 적용된 라이브패치는 그대로 둡니다 (보안 수정 유지).
func (s *Session) Uninstall(b *Bundle, removePatches bool) error {
	script, err := os.ReadFile(b.Path("uninstall-agent.sh"))
	if err != nil {
		return err
	}
	s.step("에이전트 제거")
	cmd := s.sudo() + "bash -s --"
	if removePatches {
		cmd += " --remove-patches"
	}
	_, err = s.run(cmd, string(script))
	return err
}
