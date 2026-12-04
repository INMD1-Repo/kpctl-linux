// 이 파일: 에이전트를 원격 제거하고 요청에 따라 컨트롤러 등록을 삭제합니다.
package main

import (
	"fmt"

	"kpctl/internal/client"
	"kpctl/internal/remote"
)

const uninstallUsage = `사용법: kpctl uninstall [옵션] <호스트...>

  에이전트를 지우고 컨트롤러 등록도 삭제합니다.
  적용 중인 라이브패치는 기본으로 유지합니다 (내리려면 -remove-patches).

옵션:`

// 지정한 호스트에서 에이전트를 제거하고 컨트롤러 등록을 정리합니다.
func cmdUninstall(c *client.Client, args []string) error {
	fs := newCommandFlagSet("uninstall", uninstallUsage)
	r := addRemoteFlags(fs)
	removePatches := fs.Bool("remove-patches", false, "적용 중인 kpctl_ 라이브패치도 내림 (막은 CVE 가 다시 열림)")
	keepReg := fs.Bool("keep-registration", false, "컨트롤러 등록은 지우지 않음")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if r.fromDHCP {
		return fmt.Errorf("uninstall 에는 -from-dhcp 를 쓸 수 없습니다 (지울 호스트를 직접 지정하세요)")
	}
	targets, bundle, err := r.prepare(fs)
	if err != nil {
		return err
	}
	fmt.Printf("%d대 제거 시작 (패치 %s)\n\n", len(targets), map[bool]string{true: "내림", false: "유지"}[*removePatches])

	results := runAll(targets, r.parallel, func(target string) (res hostResult) {
		s := &remote.Session{SSH: r.loginFor(target), Target: target, OnStep: progress}
		defer func() { res.logFile = saveLog(r.logDir, target, "uninstall", s) }()

		problems, _, err := s.Preflight(remote.PreflightOptions{})
		res.hostname = s.Facts.Hostname
		if err != nil {
			return res.preflightFailure(err)
		}
		if len(problems) > 0 {
			return res.preflightProblems(problems)
		}
		if err := s.Uninstall(bundle, *removePatches); err != nil {
			res.result, res.note = "제거 실패", err.Error()
			return res
		}
		res.ok, res.result = true, "제거 완료"
		res.note = map[bool]string{true: "패치 내림", false: "패치 유지"}[*removePatches]

		if !*keepReg {
			host, err := resolveHost(c, res.hostname)
			switch {
			case err != nil:
				res.note += ", 등록 없음"
			case c.Do("DELETE", "/api/hosts/"+host.ID, nil, nil) != nil:
				res.note += ", 등록 삭제 실패 (kpctl host delete 로 직접)"
			default:
				res.note += ", 등록 삭제"
			}
		}
		return res
	})
	return printResults(results, r.logDir)
}
