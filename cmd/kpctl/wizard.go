// 이 파일: 질문으로 만든 설치 계획을 점검하고 확인받은 호스트에 설치합니다.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/client"
)

// shellJoin 은 다음에 그대로 붙여 넣을 수 있는 명령줄을 만듭니다.
func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.Trim(a, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@=,") == "" {
			out[i] = a
		} else {
			out[i] = shQuote(a)
		}
	}
	return strings.Join(out, " ")
}

// accountHelp 는 "SSH 접속 계정" 질문 앞에 지금 시도할 계정·키를 알려 줍니다 (어떤 키로 들어가는지 헷갈리지 않게).
func accountHelp(p *prompter) {
	def := os.Getenv("KPCTL_SSH_USER")
	if def == "" {
		def = "(ssh 기본)"
	}
	fmt.Fprintf(p.out, "  엔터를 치면 컨트롤러 키(계정 %s) → 저장한 키 순서로 자동으로 시도합니다.\n", def)
	for _, k := range storedKeys() {
		fmt.Fprintf(p.out, "    저장한 키 %-16s 계정 %-14s 용도 %s\n", filepath.Base(k), showUser(keyUser(k)), roleDesc(k))
	}
	fmt.Fprintln(p.out, "  특정 계정으로만 접속하려면 그 계정 이름을 입력하세요 (예: root, ubuntu).")
}

// wizardPlan 은 질문으로 정한 설치 한 건입니다.
type wizardPlan struct {
	command string   // "install" | "install-builder"
	source  []string // 자동으로 대상을 읽는 옵션 (-from-dhcp 또는 -hosts-file 경로)
	flags   []string // 설치 옵션
	hosts   []string // 직접 지정한 호스트
	kernels []string // install-builder 대상 커널
	setup   []string // install-builder 의 "--" 뒤 setup-builder.sh 옵션
	user    string   // SSH 접속 계정 (키 등록 제안에 씀)
}

func (w *wizardPlan) args(check bool) []string {
	out := []string{}
	if check {
		out = append(out, "-check")
	}
	out = append(out, w.source...)
	out = append(out, w.flags...)
	out = append(out, w.hosts...)
	out = append(out, w.kernels...)
	if len(w.setup) > 0 {
		out = append(out, "--")
		out = append(out, w.setup...)
	}
	return out
}

// runWizard 는 마지막 점검을 통과한 호스트를 확인받고 그 주소로 설치합니다.
func runWizard(c *client.Client, p *prompter, w *wizardPlan, run func(*client.Client, []string) ([]hostResult, error), sshKey func(*client.Client, []string) error) error {
	fmt.Fprintf(p.out, "\n입력한 조건으로 다시 실행할 명령:\n  sudo kpctl %s %s\n\n", w.command, shellJoin(w.args(false)))
	for {
		fmt.Fprintln(p.out, "■ 설치 사전 점검 (Debian은 APT 패키지 목록 갱신)")
		results, err := run(c, w.args(true))
		if len(results) == 0 {
			return err
		}
		var passed, sshFailed []string
		for _, result := range results {
			if result.ok {
				passed = append(passed, result.target)
			} else if result.result == sshFailureResult {
				sshFailed = append(sshFailed, result.target)
			}
		}
		if err != nil {
			fmt.Fprintf(p.out, "\n점검 실패: %v\n", err)
		}
		if len(sshFailed) > 0 {
			fmt.Fprintf(p.out, "SSH 접속 실패 대상: %s\n", strings.Join(sshFailed, " "))
			if len(passed) > 0 {
				fmt.Fprintf(p.out, "N을 선택하면 점검을 통과한 %d대만 설치 대상으로 남습니다.\n", len(passed))
			}
			again, err := p.yes("SSH 키를 등록하고 다시 점검할까요", false)
			if err != nil {
				return err
			}
			if again {
				if err := sshKey(c, w.copyArgs(sshFailed)); err != nil {
					fmt.Fprintf(p.out, "키 등록 실패: %v\n", err)
				}
				continue
			}
		}
		if len(passed) == 0 {
			return fmt.Errorf("점검을 통과한 서버가 없어 설치하지 않았습니다")
		}
		fmt.Fprintf(p.out, "\n점검을 통과한 설치 대상 %d대: %s\n", len(passed), strings.Join(passed, " "))
		ok, err := p.yes("이 서버에 설치할까요", true)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(p.out, "설치하지 않았습니다.")
			return nil
		}
		install := *w
		install.source = nil
		install.hosts = passed
		_, err = run(c, install.args(false))
		return err
	}
}

// copyArgs 는 접속에 실패한 호스트에 키를 등록할 인자입니다.
func (w *wizardPlan) copyArgs(hosts []string) []string {
	out := []string{"copy"}
	if w.user != "" {
		out = append(out, "-ssh-user", w.user)
	}
	return append(out, hosts...)
}

func agentWizard(c *client.Client) error {
	p := newPrompter()
	_, err := os.Stat(getDHCPPaths().leases)
	w, err := askAgentPlan(p, err == nil)
	if err != nil {
		return err
	}
	return runWizard(c, p, w, runAgentInstall, cmdSSHKey)
}

func builderWizard(c *client.Client) error {
	p := newPrompter()
	w, err := askBuilderPlan(p)
	if err != nil {
		return err
	}
	return runWizard(c, p, w, runBuilderInstall, cmdSSHKey)
}
