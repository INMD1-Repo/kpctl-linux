// 이 파일: 빌더 설치 플래그와 위치 인자를 해석하고 호스트 목록을 구성합니다.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const installBuilderUsage = `사용법: kpctl install-builder [옵션] <호스트...> [대상 커널...] [-- 설치 스크립트 옵션]
        kpctl install-builder                         (터미널에서 인자 없이: 질문형 설치)

  SSH 로 호스트를 점검하고 묶음과 설정을 복사한 뒤 설치와 컨트롤러 보고를 확인합니다. 옵션은 호스트 이름보다 앞에 써야 합니다.

  빌더는 Ubuntu·Debian 전용 묶음으로 나뉘어 있습니다 (dist/builder/ubuntu, debian).
  대상 커널 이름(6.8.0-136-generic → Ubuntu, 6.1.0-57-amd64 → Debian)과
  호스트 OS 를 대조해 맞는 묶음 하나만 복사·설치합니다. 커널과 호스트 배포판이 다르면 설치하지 않습니다.

  Ubuntu 빌더에서 대상 커널(예: 6.8.0-136-generic)을 생략하면, 컨트롤러에 등록된 호스트 중 빌드 서버와 같은
  Ubuntu 시리즈의 GA 커널을 자동으로 고릅니다. 커널 인자는 호스트별로 같은 시리즈인 것만 넘깁니다.
  "--" 뒤의 값은 setup-builder.sh 에 그대로 넘깁니다 (--memory-mib, --jobs, --cache-gib, --no-cache,
  --host-mode, --no-start 등; sudo ./setup-builder.sh --help 참고).

  Debian 12 AMD64 는 대상과 같은 릴리스의 전용 VM 에 설치합니다.
  커널을 생략하면 같은 릴리스의 식별된 등록 호스트 커널을 준비합니다. 등록된 track 은 빌드 ID 까지 대조합니다.
  setup-native-builder.sh 에는 -- 뒤에 --jobs N, --no-start 를 줄 수 있습니다.
  기존 /etc/kpctl/native-builder/worker.json 과 토큰은 -reset-config 를 줄 때 갱신합니다.

  빌드 서비스 실행 계정은 -build-user 로 고릅니다 (기본 kpbuild, 재설치 때는 기존 계정 유지).
  SSH 로 접속할 계정은 -ssh-user (또는 user@호스트) 입니다.

  호스트에 이미 /etc/kpctl/builder.json 이 있으면 그 설정을 유지합니다 (새로 만들려면 -reset-config).
  SSH 키가 아직 없다면 먼저 kpctl ssh-key copy <호스트> 또는 kpctl ssh-key add.

  예) kpctl install-builder -check build-noble                       점검만
      kpctl install-builder build-noble                               등록 호스트 기준 커널 자동 선택
      kpctl install-builder build-jammy 5.15.0-160-generic -- --memory-mib 16384
      kpctl install-builder -stop-running build-noble                 실행 중인 빌더 업그레이드
      kpctl install-builder -ssh-user ubuntu -build-user builder build-noble   접속·실행 계정 지정

옵션:`

var buildUserName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// setup-builder.sh 옵션 중 kpctl install-builder 가 직접 정하는 것
var managedSetupArgs = map[string]string{
	"--target": "대상 커널 위치 인자", "--worker": "-reset-config", "--token-file": "-builder-token-file",
	"--config": "-reset-config / 기존 builder.json", "--ca-file": "-ca", "--plan": "-check", "--user": "-build-user", "--help": "", "-h": "",
}

// splitBuilderArgs 는 위치 인자를 호스트, 대상 커널, "--" 뒤 setup-builder.sh 옵션으로 나눕니다.
// Debian 커널을 호스트로 오인해 SSH 로 접속하지 않습니다. 빌드할 수 없는 배포판 커널(Debian 13 등)은
// 접속 전에 이유와 함께 거부합니다.
func splitBuilderArgs(args []string) (hosts, kernels, setup []string, err error) {
	var native []string
	for i, a := range args {
		if a == "--" {
			setup = append(setup, args[i+1:]...)
			break
		}
		switch {
		case nativeKernelProblem(a) != "":
			native = append(native, nativeKernelProblem(a))
		case isKernelArg(a): // Ubuntu 커널, 또는 네이티브 빌더로 빌드할 Debian 12 커널
			kernels = append(kernels, a)
		case strings.HasPrefix(a, "-"):
			return nil, nil, nil, fmt.Errorf("%q 가 옵션처럼 보입니다. kpctl 옵션은 호스트 앞에, setup-builder.sh 옵션은 -- 뒤에 쓰세요", a)
		default:
			hosts = append(hosts, a)
		}
	}
	if len(native) > 0 {
		return nil, nil, nil, fmt.Errorf("%s.\n%s", strings.Join(unique(native), ".\n"), nativeBuilderHint)
	}
	for _, a := range setup {
		if hint, ok := managedSetupArgs[a]; ok {
			if hint != "" {
				hint = " (대신 " + hint + ")"
			}
			return nil, nil, nil, fmt.Errorf("setup-builder.sh 옵션 %s 는 kpctl install-builder 가 정합니다%s", a, hint)
		}
	}
	return hosts, unique(kernels), setup, nil
}

func hasArg(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// addAutoPinFlags 는 -auto-pin / -no-auto-pin 을 등록하고, 파싱 뒤 수동 독립 핀
// 검증을 쓸지(true) 돌려주는 함수를 반환합니다. 기본은 수동이며 -no-auto-pin 이
// -auto-pin 보다 우선합니다.
func addAutoPinFlags(fs *flag.FlagSet) (manualPins func() bool) {
	autoPin := fs.Bool("auto-pin", false, "네이티브 빌더 설치 후 빌더의 기준 영수증을 컨트롤러 승인 핀으로 등록하고 native_auto_pin(자동 수집·후보 핀 등록)을 켬. 빌더 토큰 보유자가 승인 핀을 추가할 수 있게 되어 신뢰 경계가 빌더까지 넓어짐")
	noAutoPin := fs.Bool("no-auto-pin", false, "수동 독립 핀 검증 사용 (기본값. 이전 버전 호환용이며 -auto-pin 보다 우선)")
	return func() bool { return *noAutoPin || !*autoPin }
}

// 옵션을 해석하고 setup 스크립트에 전달할 값과 대상 호스트를 정합니다.
func parseBuilderInstall(args []string) (*builderInstallPlan, error) {
	fs := newCommandFlagSet("install-builder", installBuilderUsage)
	plan := &builderInstallPlan{remote: addRemoteFlags(fs)}
	fs.Lookup("bundle").Usage = "빌더 설치 묶음 디렉터리 (ubuntu/·debian/ 가 든 dist/builder 전체; 기본: kpctl 옆 builder/ 또는 /usr/local/share/kpctl/builder)"
	fs.Lookup("bundle").DefValue = defaultBuilderBundleDir()
	plan.remote.bundleDir = defaultBuilderBundleDir()
	fs.StringVar(&plan.tokenFile, "builder-token-file", filepath.Join(tokenDirectory(), "builder.token"), "빌더 토큰 파일 (컨트롤러 builder_token 과 같은 값)")
	fs.StringVar(&plan.ctrlURL, "controller-url", os.Getenv("KPCTL_URL"), "빌드 서버가 접속할 컨트롤러 주소 (기본: KPCTL_URL)")
	fs.StringVar(&plan.caFile, "ca", os.Getenv("KPCTL_CA"), "CA 인증서 파일 → 빌드 서버의 /etc/kpctl/tls/ca.crt (기본: KPCTL_CA)")
	fs.BoolVar(&plan.checkOnly, "check", false, "사전 점검만 진행 (Debian은 APT 패키지 목록 갱신)")
	fs.BoolVar(&plan.force, "force", false, "점검에서 문제가 나와도 설치 진행 (원인을 알 때만)")
	fs.BoolVar(&plan.stopRunning, "stop-running", false, "실행 중인 kpctl-builder 를 멈추고 다시 설치 (진행 중인 빌드는 실패)")
	fs.BoolVar(&plan.resetConfig, "reset-config", false, "호스트에 있는 builder.json 을 버리고 이 컨트롤러 기준으로 새로 만듦")
	manualPins := addAutoPinFlags(fs)
	buildUser := fs.String("build-user", "", "빌드 서비스 실행 계정 (비우면 kpbuild, 재설치 때는 기존 서비스 계정). 없으면 만듭니다")
	fs.DurationVar(&plan.timeout, "timeout", 4*time.Hour, "설치 명령 하나의 최대 시간 (커널 git clone·이미지 준비 포함)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if plan.remote.fromDHCP {
		return nil, fmt.Errorf("install-builder 에는 -from-dhcp 를 쓸 수 없습니다 (빌드 서버를 직접 지정하세요)")
	}
	hosts, kernels, setupArgs, err := splitBuilderArgs(fs.Args())
	if err != nil {
		return nil, err
	}
	if plan.remote.hostsFile != "" {
		fromFile, err := readHostsFile(plan.remote.hostsFile)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, fromFile...)
	}
	hosts = unique(hosts)
	if *buildUser != "" {
		if !buildUserName.MatchString(*buildUser) || *buildUser == "root" {
			return nil, fmt.Errorf("잘못된 빌드 계정 %q (소문자·숫자·_·- 32자 이내, root 불가)", *buildUser)
		}
		setupArgs = append([]string{"--user", *buildUser}, setupArgs...)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("빌드 서버 호스트를 주세요 (kpctl install-builder -h)")
	}
	plan.hosts, plan.kernels, plan.setupArgs = hosts, kernels, setupArgs
	plan.manualPins = manualPins()
	return plan, nil
}
