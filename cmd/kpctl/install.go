// 이 파일: 에이전트 설치 옵션을 읽고 각 호스트에서 점검과 설치를 실행합니다.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/remote"
)

const installUsage = `사용법: kpctl install [옵션] <호스트...>
        kpctl install [옵션] -hosts-file hosts.txt
        kpctl install                                 (터미널에서 인자 없이: 질문형 설치)

  SSH 로 접속해 점검 → 파일 복사 → install-agent.sh 실행 → 컨트롤러 등록 확인까지 합니다.
  옵션은 호스트 이름보다 앞에 써야 합니다. 다시 실행하면 재설치(업그레이드)됩니다.

  SSH 키·사용자·토큰 위치는 컨트롤러 구축 때 만든 /etc/kpctl/kpctl.env 의 값을 기본으로 씁니다.
  호스트에 키를 아직 등록하지 않았다면 먼저 kpctl ssh-key copy <호스트...>

  예) kpctl install -check -hosts-file hosts.txt          점검만
      kpctl install -group canary server-01                카나리 1대
      kpctl install -group server -hosts-file hosts.txt      나머지

옵션:`

// 터미널에서 인자 없이 실행하면 질문형으로 설치 대상을 선택합니다.
func cmdInstall(c *client.Client, args []string) error {
	if wantsWizard(args) { // 터미널에서 인자 없이 실행 → 질문형 (wizard.go)
		return agentWizard(c)
	}
	_, err := runAgentInstall(c, args)
	return err
}

// 호스트와 설치 모드가 정해진 뒤 토큰을 읽고 대상마다 같은 옵션을 적용합니다.
func runAgentInstall(c *client.Client, args []string) ([]hostResult, error) {
	fs := newCommandFlagSet("install", installUsage)
	r := addRemoteFlags(fs)
	r.clientOnly = true
	group := fs.String("group", "", "등록 그룹 이름 → KPCTL_TOKEN_DIR/enroll-<그룹>.token 사용 (예: canary, server)")
	tokenFile := fs.String("enroll-token-file", "", "등록 토큰 파일 (-group 대신 직접 지정). 토큰에 따라 링·재부팅 정책이 정해짐")
	ctrlURL := fs.String("controller-url", os.Getenv("KPCTL_URL"), "호스트가 접속할 컨트롤러 주소 (기본: KPCTL_URL)")
	caFile := fs.String("ca", os.Getenv("KPCTL_CA"), "CA 인증서 파일 → 호스트의 /etc/kpctl/ca.crt (기본: KPCTL_CA)")
	checkOnly := fs.Bool("check", false, "사전 점검만 진행 (Debian은 APT 패키지 목록 갱신)")
	force := fs.Bool("force", false, "Debian·Ubuntu에서 점검 문제가 있어도 설치 진행 (원인을 알 때만)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if ok, err := r.loadDHCPTargets(c, fs); !ok {
		return nil, err
	}
	targets, bundle, err := r.prepare(fs)
	if err != nil {
		return nil, err
	}
	var token string
	if !*checkOnly {
		if *group != "" && *tokenFile == "" {
			*tokenFile = filepath.Join(tokenDirectory(), "enroll-"+*group+".token")
		}
		if *tokenFile == "" {
			return nil, fmt.Errorf("-group 또는 -enroll-token-file 이 필요합니다 (점검만 하려면 -check)")
		}
		token, err = readInstallToken(*tokenFile, "등록 토큰")
		if err != nil {
			return nil, err
		}
	}
	mode := "설치"
	if *checkOnly {
		mode = "점검"
	}
	fmt.Printf("%d대 %s 시작 (동시 %d대, 에이전트 %s, 컨트롤러 %s)\n\n", len(targets), mode, r.parallel, bundle.Arch, *ctrlURL)

	results := runAll(targets, r.parallel, func(target string) (res hostResult) {
		s := &remote.Session{SSH: r.loginFor(target), Target: target, OnStep: progress}
		defer func() { res.logFile = saveLog(r.logDir, target, "install", s) }()
		opts := remote.InstallOptions{ControllerURL: *ctrlURL, EnrollToken: token, CAFile: *caFile}
		return installAgentOnHost(c, s, bundle, opts, *checkOnly, *force)
	})
	return results, printResults(results, r.logDir)
}

// 호스트 사실 정보를 점검한 뒤 설치하고 최근 등록을 확인합니다.
func installAgentOnHost(c *client.Client, session *remote.Session, bundle *remote.Bundle, opts remote.InstallOptions, checkOnly, force bool) (result hostResult) {
	// 1) 점검
	problems, warnings, err := session.Preflight(remote.PreflightOptions{
		ForInstall: true, Arch: bundle.Arch, Mirrors: bundle.Mirrors, ControllerURL: opts.ControllerURL,
	})
	result.hostname = session.Facts.Hostname
	if err != nil {
		return result.preflightFailure(err)
	}
	printHostWarnings(session.Target, warnings)
	forceInstall := force && (session.Facts.Distro == "debian" || session.Facts.Distro == "ubuntu")
	if len(problems) > 0 && (checkOnly || !forceInstall) {
		return result.preflightProblems(problems)
	}
	if checkOnly {
		result.ok, result.result = true, "점검 통과"
		result.note = fmt.Sprintf("%s %s", session.Facts.Kernel, session.Facts.Arch)
		if len(warnings) > 0 {
			result.note += " / " + strings.Join(warnings, " / ")
		}
		return result
	}

	// 2) 설치
	err = session.Install(bundle, opts)
	if err != nil {
		return result.installFailure(err)
	}

	// 3) 컨트롤러에 등록됐는지 확인
	progress(session.Target, "컨트롤러 등록 확인")
	host, err := waitRegistered(c, session, time.Minute)
	if err != nil {
		result.result, result.note = "등록 미확인", err.Error()
		return result
	}
	result.ok, result.result = true, "설치 완료"
	result.note = fmt.Sprintf("%s, 링 %d, 정책 %s", host.ID, host.Ring, host.RebootPolicy)
	return result
}
