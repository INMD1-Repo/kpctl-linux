// 이 파일: 미등록 호스트를 찾아 SSH 접속과 설치 결과에 따라 자동 등록합니다.
//
// 대상: 관리망 DHCP의 동적 임대 + 호스트 목록 파일(/etc/kpctl/autoenroll-hosts).
// kpctl-autoenroll.timer 가 1분마다 한 번씩 실행합니다. 실패한 호스트는 다음 실행 때 다시 시도합니다.
// 커널마다 첫 호스트는 카나리 그룹(링 1), 나머지는 일반 그룹으로 등록해서 단계 배포가 되게 합니다.
// 자동 등록하면 안 되는 호스트(빌드 서버 등)는 -ignore-file 에 적습니다.
//
// 설치는 클라이언트 키(컨트롤러 SSH 키, 빌드 서버 전용이 아닌 저장 키)로 로그인되는 호스트에만 합니다.
// 빌드 서버 전용 키(ssh-key add -role builder)로만 들어가지는 서버에는 설치하지 않습니다. 먼저 로그인해 보고,
// 키가 아직 없으면(Permission denied) 실패로 치지 않고 "키 대기" 로 건너뜁니다.
// 그래서 키를 저장하거나 kpctl ssh-key copy·cloud-init 으로 키를 넣는 순간, 다음 실행(1분 안)에 자동으로 설치됩니다.
// 같은 호스트에 대한 "키 대기" 안내는 상태가 바뀔 때만 출력합니다 (1분마다 로그가 쌓이지 않도록).
// 등록을 확인한 클라이언트의 동적 DHCP 임대는 실행 끝에 지금 IP 그대로 무기한 고정합니다 (autoenroll_dhcp.go).
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/dhcp"
	"kpctl/internal/remote"
)

const autoenrollUsage = `사용법: kpctl autoenroll [옵션]

  아직 등록되지 않은 호스트에 질문 없이 에이전트를 설치합니다 (한 번 돌고 끝남, 타이머가 1분마다 실행).
  관리망 DHCP에서는 고정 IP를 제외한 동적 임대를 찾습니다.
  호스트 목록 파일(기본 /etc/kpctl/autoenroll-hosts)에 직접 적은 IP 또는 이름도 대상에 포함합니다.
  클라이언트 키로 로그인되는 호스트에만 설치하고, 키가 없는 호스트는 키가 들어올 때까지 기다립니다.
  빌드 서버 전용 키(kpctl ssh-key add -role builder)로는 설치하지 않습니다.
  등록한 클라이언트의 동적 DHCP 임대는 지금 IP 그대로 무기한 고정합니다 (kpctl dhcp reserve 와 같음).
  컨트롤러·빌드 서버(/etc/kpctl/{controller,builder}.json 이 있는 서버)는 건너뜁니다.

옵션:`

// 등록 상태와 이전 실행 기록을 기준으로 이번 실행의 대상을 정합니다.
func cmdAutoenroll(c *client.Client, args []string) error {
	fs := newCommandFlagSet("autoenroll", autoenrollUsage)
	options := addRemoteFlags(fs)
	canary := fs.String("canary-group", "canary", "커널마다 첫 호스트의 등록 그룹")
	group := fs.String("group", "server", "나머지 호스트의 등록 그룹")
	ignoreFile := fs.String("ignore-file", "/etc/kpctl/autoenroll-ignore", "제외할 호스트 파일 (IP, MAC, 이름. 한 줄에 하나)")
	dryRun := fs.Bool("dry-run", false, "대상만 보여 주고 설치하지 않음")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// 등록 정보를 못 읽으면 전부 미등록으로 보여 재설치하게 되므로 여기서 멈춥니다.
	status, err := getStatus(c)
	if err != nil {
		return fmt.Errorf("컨트롤러 등록 정보를 읽지 못했습니다: %w", err)
	}
	targets, err := loadAutoenrollTargets(options, status.Hosts, *ignoreFile)
	if err != nil {
		return err
	}
	// 지난 실행에서 등록을 확인한 대상(이름 없는 임대·IP 로 적은 호스트)은 다시 접속하지 않습니다.
	doneFile := filepath.Join(options.logDir, "enrolled")
	done := readDone(doneFile)
	targets = skipDone(targets, done, status.Hosts)
	if len(targets) == 0 {
		if *dryRun {
			return nil
		}
		return pinEnrolledLeases(getDHCPPaths(), options.logDir, done, registeredHostNames(status.Hosts))
	}
	// 무인 실행이라 처음 보는 호스트 키는 기록하고 진행합니다. 바뀐 호스트 키는 ssh 가 계속 거부합니다.
	options.acceptNew = true
	if err := options.prepareSSH(); err != nil {
		return err
	}
	if *dryRun {
		return printAutoenrollPreview(options, targets)
	}
	bundle, err := remote.OpenBundle(options.bundleDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(options.logDir, 0o700); err != nil {
		return err
	}
	canaryToken, err := readEnrollToken(*canary)
	if err != nil {
		return err
	}
	groupToken, err := readEnrollToken(*group)
	if err != nil {
		return err
	}
	run := enrollmentRun{
		client: c, remote: options, bundle: bundle, done: done,
		group: *group, canary: *canary, groupToken: groupToken, canaryToken: canaryToken,
		hasCanary: canaryKernels(status.Hosts), registered: registeredHostNames(status.Hosts),
	}
	enrollErr := run.enrollAll(targets, doneFile)
	return errors.Join(enrollErr, pinEnrolledLeases(getDHCPPaths(), options.logDir, run.done, run.registered))
}

// 설치 전 키를 확인하고 대상별 접속 상태를 표시합니다.
func printAutoenrollPreview(r *remoteFlags, targets []dhcp.Lease) error {
	names := map[keyState]string{keyOK: "키 확인 → 설치 대상", keyMissing: "키 대기", keyUnreachable: "접속 안 됨", keyError: "오류"}
	tw := newTable()
	fmt.Fprintln(tw, "IP\tMAC\t이름\t상태\t설명")
	for _, lease := range targets {
		login, state, detail := pickClientLogin(&r.ssh, lease.IP)
		if login != nil {
			detail = "접속: " + loginDesc(login)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", lease.IP, lease.MAC, dash(lease.Name), names[state], detail)
	}
	return tw.Flush()
}

// 앞선 호스트의 등록 결과가 다음 호스트의 링 배정과 중복 설치 판단에 쓰입니다.
type enrollmentRun struct {
	client                  *client.Client
	remote                  *remoteFlags
	bundle                  *remote.Bundle
	group, canary           string
	groupToken, canaryToken string
	hasCanary, registered   map[string]bool
	done                    map[string]string
}

// 임대를 순서대로 처리하고 다음 실행에서 참고할 키 대기 및 등록 기록을 저장합니다.
func (run *enrollmentRun) enrollAll(targets []dhcp.Lease, doneFile string) error {
	waitFile := filepath.Join(run.remote.logDir, "key-waiting")
	prevWaiting := readWaiting(waitFile)
	waiting := map[string]bool{}
	failed := 0
	for _, lease := range targets {
		// 1. 컨트롤러 키·저장한 관리자 키로 로그인되는지 먼저 확인 (로그인되는 호스트만 설치)
		login, state, detail := pickClientLogin(&run.remote.ssh, lease.IP)
		switch state {
		case keyMissing, keyUnreachable:
			waiting[lease.MAC] = true
			if !prevWaiting[lease.MAC] {
				progress(lease.IP, "키 대기: "+detail)
			}
			continue
		case keyError:
			failed++
			progress(lease.IP, "실패: "+detail)
			continue
		}
		progress(lease.IP, "로그인 확인 ("+loginDesc(login)+") → 설치 시작")

		session := &remote.Session{SSH: login, Target: lease.IP, OnStep: progress}
		group, err := run.installAgent(session, lease)
		if err != nil {
			failed++
			progress(lease.IP, "실패: "+firstLine(err))
			continue
		}
		if group == "" {
			continue
		}
		run.registered[shortName(session.Facts.Hostname)] = true
		run.done[lease.MAC] = session.Facts.Hostname
		if group == run.canary {
			run.hasCanary[session.Facts.Kernel] = true
		}
		progress(lease.IP, fmt.Sprintf("자동 등록 완료: %s, 커널 %s, 그룹 %s", session.Facts.Hostname, session.Facts.Kernel, group))
	}
	writeWaiting(waitFile, waiting)
	writeDone(doneFile, run.done)
	if failed > 0 {
		return fmt.Errorf("%d대 중 %d대 실패 (다음 실행 때 다시 시도)", len(targets), failed)
	}
	return nil
}

// 이미 등록된 호스트와 인프라를 제외하고 커널별 첫 호스트에 카나리 토큰을 씁니다.
func (run *enrollmentRun) installAgent(session *remote.Session, lease dhcp.Lease) (string, error) {
	defer saveLog(run.remote.logDir, lease.IP, "install", session)
	problems, warnings, err := session.Preflight(remote.PreflightOptions{
		ForInstall: true, Arch: run.bundle.Arch, Mirrors: run.bundle.Mirrors, ControllerURL: os.Getenv("KPCTL_URL"),
	})
	if err != nil {
		return "", err
	}
	printHostWarnings(lease.IP, warnings)
	if session.Facts.Role == "infra" {
		progress(lease.IP, "건너뜀: 컨트롤러 또는 빌드 서버")
		run.done[lease.MAC] = doneInfra
		return "", nil
	}
	if session.Facts.TestVMGuest == "yes" {
		progress(lease.IP, "건너뜀: 시험 VM (kpctl testvm setup 으로 준비한 게스트)")
		run.done[lease.MAC] = doneTestVM
		return "", nil
	}
	// 임대에 이름이 없으면 접속해 봐야 등록 여부를 알 수 있습니다.
	if run.registered[shortName(session.Facts.Hostname)] {
		run.done[lease.MAC] = session.Facts.Hostname
		return "", nil
	}
	if len(problems) > 0 {
		return "", fmt.Errorf("점검 실패: %s", strings.Join(problems, "; "))
	}
	group, token := run.group, run.groupToken
	if !run.hasCanary[session.Facts.Kernel] {
		group, token = run.canary, run.canaryToken
	}
	if err := session.Install(run.bundle, remote.InstallOptions{
		ControllerURL: os.Getenv("KPCTL_URL"), EnrollToken: token, CAFile: os.Getenv("KPCTL_CA"),
	}); err != nil {
		return "", err
	}
	_, err = waitRegistered(run.client, session, time.Minute)
	return group, err
}
