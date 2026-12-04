// 이 파일: 업데이트 플래그를 해석하고 채널과 원격 빌더 옵션 조합을 확인합니다.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"kpctl/internal/updater"
)

type updateFlags struct {
	local    updater.Options
	builders remoteBuilderUpdateOpts
	roleSpec string

	dev, now                   bool
	installHook, uninstallHook bool
	noBuilders                 bool
}

// 플래그 앞뒤에 올 수 있는 now 인자를 처리하고 업데이트 채널을 선택합니다.
func parseUpdateFlags(args []string, stderr io.Writer) (*updateFlags, error) {
	nowArg := false
	if len(args) > 0 && args[0] == "now" {
		nowArg = true
		args = args[1:]
	}

	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, updateUsage)
		fs.PrintDefaults()
	}
	flags := &updateFlags{}
	flags.bindLocalFlags(fs)
	flags.bindBuilderFlags(fs)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	rest := fs.Args()
	for _, a := range rest {
		if a == "now" && !nowArg && !flags.now {
			nowArg = true
			continue
		}
		return nil, fmt.Errorf("알 수 없는 인자: %s (사용법: kpctl update -h)", a)
	}
	useNow := nowArg || flags.now
	if flags.installHook && flags.uninstallHook {
		return nil, fmt.Errorf("-install-hook 과 -uninstall-hook 은 함께 지정할 수 없습니다")
	}
	if flags.dev && useNow {
		return nil, fmt.Errorf("-dev 와 now(-now) 는 함께 지정할 수 없습니다")
	}
	if flags.local.Branch != "" && (flags.dev || useNow) {
		return nil, fmt.Errorf("-branch 는 -dev 또는 now(-now) 와 함께 지정할 수 없습니다")
	}
	flags.builders.Explicit = flags.builders.Explicit || strings.TrimSpace(flags.builders.HostSpec) != ""
	if flags.noBuilders && flags.builders.Explicit {
		return nil, fmt.Errorf("-no-builders 는 -builders 또는 -builder-hosts 와 함께 지정할 수 없습니다")
	}
	flags.local.Channel = updater.ChannelRelease
	switch {
	case flags.dev:
		flags.local.Channel = updater.ChannelDev
	case useNow:
		flags.local.Channel = updater.ChannelNow
	case strings.TrimSpace(flags.local.Branch) != "":
		flags.local.Channel = updater.ChannelCustom
	}
	return flags, nil
}

// 로컬 저장소, 서비스 및 훅에 관한 옵션을 등록합니다.
func (flags *updateFlags) bindLocalFlags(fs *flag.FlagSet) {
	fs.BoolVar(&flags.dev, "dev", false, "개발 버전 채널(origin/Dev)로 업데이트")
	fs.BoolVar(&flags.now, "now", false, "현재 체크아웃된 자기 브랜치의 최신 커밋으로 업데이트")
	fs.StringVar(&flags.local.Branch, "branch", "", "특정 브랜치를 직접 지정해 업데이트")
	fs.BoolVar(&flags.local.Check, "check", false, "버전 비교와 감지 역할·원격 빌더만 출력하고 실제 업데이트는 하지 않음")
	fs.BoolVar(&flags.local.Force, "force", false, "이미 같은 커밋이어도 강제로 다시 빌드·설치")
	fs.StringVar(&flags.local.RepoDir, "repo", "", "kpctl-linux Git 저장소 경로 (미지정 시 자동 탐색, 없으면 /opt/kpctl/src 에 복제)")
	fs.StringVar(&flags.local.Remote, "remote", updater.DefaultRemote, "Git 원격 이름")
	fs.StringVar(&flags.local.RemoteURL, "remote-url", updater.DefaultRemoteURL, "저장소가 없을 때 복제할 원격 주소")
	fs.StringVar(&flags.roleSpec, "role", "auto", "업데이트할 역할 (auto, controller, builder, native-builder; 쉼표로 복수 지정)")
	fs.BoolVar(&flags.local.BuildWeb, "web", false, "관리자 웹(npm)을 다시 빌드한 뒤 컨트롤러에 포함")
	fs.BoolVar(&flags.local.NoRestart, "no-restart", false, "파일만 갱신하고 서비스 재시작 생략")
	fs.BoolVar(&flags.installHook, "install-hook", false, "저장소에 git pull 자동 업데이트(post-merge) 훅만 설치")
	fs.BoolVar(&flags.uninstallHook, "uninstall-hook", false, "저장소의 git pull 자동 업데이트 훅 제거")
	fs.BoolVar(&flags.local.NoHook, "no-hook", false, "업데이트 시 post-merge 훅 자동 설치 생략")
	fs.BoolVar(&flags.local.FromHook, "from-hook", false, "git post-merge 훅에서 호출하는 내부 모드 (재-pull 생략)")
}

// 원격 빌더의 대상 선택 및 SSH 접속 플래그를 등록합니다.
func (flags *updateFlags) bindBuilderFlags(fs *flag.FlagSet) {
	fs.BoolVar(&flags.builders.Explicit, "builders", false, "컨트롤러가 이미 최신 상태여도 등록된 원격 빌더를 SSH 로 다시 업데이트")
	fs.BoolVar(&flags.noBuilders, "no-builders", false, "컨트롤러 업데이트 시 원격 빌더 동시 업데이트 건너뛰기")
	fs.StringVar(&flags.builders.HostSpec, "builder-hosts", "", "업데이트할 원격 빌더 이름 또는 호스트/IP (쉼표 구분; 미지정 시 컨트롤러에 등록된 원격 빌더 전체)")
	fs.StringVar(&flags.builders.BundleDir, "builder-bundle", "", "원격 빌더에 배포할 묶음 디렉터리 (기본: /usr/local/share/kpctl/builder)")
	fs.IntVar(&flags.builders.Parallel, "parallel", defaultParallelHosts, "동시에 업데이트할 원격 빌더 수")
	ssh := &sshFlags{}
	flags.builders.SSH.sshFlags = ssh
	fs.StringVar(&ssh.ssh.User, "ssh-user", os.Getenv("KPCTL_SSH_USER"), "원격 빌더 SSH 사용자 (기본: KPCTL_SSH_USER)")
	fs.StringVar(&ssh.ssh.KeyFile, "ssh-key", os.Getenv("KPCTL_SSH_KEY"), "원격 빌더 SSH 개인키 (기본: KPCTL_SSH_KEY)")
	fs.IntVar(&ssh.ssh.Port, "ssh-port", 0, "원격 빌더 SSH 포트 (기본: 22 또는 ~/.ssh/config)")
	fs.StringVar(&ssh.knownHosts, "ssh-known-hosts", os.Getenv("KPCTL_SSH_KNOWN_HOSTS"), "원격 빌더 known_hosts 파일 (기본: KPCTL_SSH_KNOWN_HOSTS)")
	fs.Var(&ssh.opts, "ssh-opt", "추가 ssh -o 옵션 (여러 번 가능)")
	fs.BoolVar(&ssh.acceptNew, "accept-new-hostkey", false, "처음 접속하는 빌더 호스트 키를 known_hosts 에 자동 추가")
}
