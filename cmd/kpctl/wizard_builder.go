// 이 파일: 빌더 설치에 사용할 호스트, 서비스 계정, 커널 및 자원을 묻습니다.
package main

import (
	"fmt"
	"strings"

	"kpctl/internal/model"
)

// askBuilderPlan 은 빌드 서버 설치에 필요한 값을 묻습니다.
func askBuilderPlan(p *prompter) (*wizardPlan, error) {
	w := &wizardPlan{command: "install-builder"}
	fmt.Fprintln(p.out, "■ 빌드 서버 설치 — 질문에 답하면 점검 후 설치합니다. [ ] 안은 엔터를 쳤을 때 값입니다.")
	fmt.Fprintln(p.out, "  빌드 서버는 패치할 호스트와 같은 OS 버전(Ubuntu 22.04·24.04·26.04, Debian 12)이어야 하고,")
	fmt.Fprintln(p.out, "  패치 대상 호스트와는 다른 서버여야 합니다 (Debian 는 같은 릴리스의 전용 VM).")
	fmt.Fprintln(p.out)

	v, err := p.need("빌드 서버 주소 (여러 대는 공백으로)")
	if err != nil {
		return nil, err
	}
	for _, h := range strings.Fields(v) {
		if why := nativeKernelProblem(h); why != "" {
			return nil, fmt.Errorf("%q 는 호스트 주소가 아닙니다. %s.\n%s", h, why, nativeBuilderHint)
		}
		if isKernelArg(h) || strings.HasPrefix(h, "-") {
			return nil, fmt.Errorf("%q 는 호스트 주소가 아닙니다 (커널 이름은 다음 질문에서 받습니다)", h)
		}
	}
	w.hosts = strings.Fields(v)
	if err := askBuilderAccounts(p, w); err != nil {
		return nil, err
	}
	if err := askBuilderKernels(p, w); err != nil {
		return nil, err
	}

	// 메모리·컴파일러 이미지·ccache 는 Ubuntu setup-builder.sh 전용입니다. Debian 커널만 골랐으면 묻지 않습니다
	// (setup-native-builder.sh 는 이 옵션을 받지 않음).
	native := len(w.kernels) > 0
	for _, k := range w.kernels {
		native = native && model.IsDistributionKernelName(k)
	}
	if native {
		fmt.Fprintln(p.out, "  Debian 네이티브 빌더: 메모리·컴파일러 이미지·ccache 질문은 Ubuntu 빌더 전용이라 건너뜁니다.")
		return askBuilderUpgrade(p, w)
	}
	if err := askUbuntuBuilderResources(p, w); err != nil {
		return nil, err
	}
	return askBuilderUpgrade(p, w)
}

// SSH 접속 계정과 빌드 서비스를 실행할 계정을 따로 묻습니다.
func askBuilderAccounts(p *prompter, w *wizardPlan) error {
	fmt.Fprintln(p.out)
	accountHelp(p)
	var err error
	if w.user, err = p.ask("SSH 접속 계정", ""); err != nil {
		return err
	}
	if w.user != "" {
		w.flags = append(w.flags, "-ssh-user", w.user)
	}

	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, "  빌드 서비스 실행 계정: 빌드 서버 안에서 kpctl-builder 가 돌아갈 일반 계정입니다 (SSH 계정과 별개, 없으면 만듦).")
	for {
		u, err := p.ask("빌드 서비스 실행 계정", "kpbuild")
		if err != nil {
			return err
		}
		if buildUserName.MatchString(u) && u != "root" {
			if u != "kpbuild" {
				w.flags = append(w.flags, "-build-user", u)
			}
			break
		}
		fmt.Fprintln(p.out, "  소문자·숫자·_·- 32자 이내, root 는 안 됩니다.")
	}
	return nil
}

// CLI와 같은 기준으로 입력한 대상 커널을 확인합니다.
func askBuilderKernels(p *prompter, w *wizardPlan) error {
	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, "  대상 커널: 엔터를 치면 컨트롤러에 등록된 호스트 중 빌드 서버와 같은 시리즈의 커널을 자동으로 고릅니다.")
	for {
		k, err := p.ask("대상 커널 (예: 6.8.0-136-generic, 여러 개는 공백)", "")
		if err != nil {
			return err
		}
		bad := ""
		for _, f := range strings.Fields(k) {
			// Debian 커널은 다시 묻지 않고 CLI 와 같이 안내 후 중단합니다 (엔터로 Ubuntu 자동 선택에 빠지지 않도록)
			if why := nativeKernelProblem(f); why != "" {
				return fmt.Errorf("%s.\n%s", why, nativeBuilderHint)
			}
			if !isKernelArg(f) {
				bad = f
			}
		}
		if bad == "" {
			w.kernels = strings.Fields(k)
			break
		}
		fmt.Fprintf(p.out, "  %q 는 커널 이름 형식이 아닙니다 (uname -r 값, 예: 6.8.0-136-generic).\n", bad)
	}
	return nil
}

// Ubuntu 설치 스크립트에 전달할 메모리, 제한 시간, 캐시 옵션을 정합니다.
func askUbuntuBuilderResources(p *prompter, w *wizardPlan) error {
	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, "  아래 세 질문은 Ubuntu 빌더 전용입니다 (Debian 빌드 서버면 엔터로 기본값).")
	for {
		m, err := p.ask("빌드 메모리 한도 MiB", "12288")
		if err != nil {
			return err
		}
		var n int
		if _, err := fmt.Sscan(m, &n); err == nil && n >= 1024 {
			if n != 12288 {
				w.setup = append(w.setup, "--memory-mib", fmt.Sprint(n))
			}
			break
		}
		fmt.Fprintln(p.out, "  1024 이상의 숫자를 입력하세요.")
	}
	fmt.Fprintln(p.out, "  컴파일러 이미지는 snapshot.ubuntu.com 에서 수백 MB 를 받습니다. 저장소가 느린 곳이면 시간을 늘리세요.")
	for {
		m, err := p.ask("컴파일러 이미지 빌드 제한 시간(분)", "180")
		if err != nil {
			return err
		}
		var n int
		if _, err := fmt.Sscan(m, &n); err == nil && n >= 10 && n <= 1440 {
			if n != 180 {
				w.setup = append(w.setup, "--image-timeout-minutes", fmt.Sprint(n))
			}
			break
		}
		fmt.Fprintln(p.out, "  10~1440 사이 숫자를 입력하세요.")
	}
	cache, err := p.yes("ccache(컴파일 캐시, 디스크 약 40 GiB)로 빌드를 빠르게 할까요", true)
	if err != nil {
		return err
	}
	if !cache {
		w.setup = append(w.setup, "--no-cache")
	}
	return nil
}

// askBuilderUpgrade 는 재설치(업그레이드) 여부를 묻습니다. Ubuntu·Debian 빌더 공통입니다.
func askBuilderUpgrade(p *prompter, w *wizardPlan) (*wizardPlan, error) {
	fmt.Fprintln(p.out)
	upgrade, err := p.yes("이미 빌더가 설치된 서버를 다시 설치(업그레이드)하는 건가요", false)
	if err != nil {
		return nil, err
	}
	if upgrade {
		stop, err := p.yes("  실행 중인 빌더를 멈추고 진행할까요 (진행 중인 빌드는 실패로 끝남)", true)
		if err != nil {
			return nil, err
		}
		if stop {
			w.flags = append(w.flags, "-stop-running")
		}
		reset, err := p.yes("  기존 빌더 설정(builder.json 또는 native-builder/worker.json)을 버리고 이 컨트롤러 기준으로 새로 만들까요", false)
		if err != nil {
			return nil, err
		}
		if reset {
			w.flags = append(w.flags, "-reset-config")
		}
	}
	return w, nil
}
