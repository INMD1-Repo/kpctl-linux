// 이 파일: 에이전트 설치에 사용할 호스트와 등록 그룹을 묻습니다.
package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// enrollGroups 는 토큰 디렉터리의 enroll-<그룹>.token 이름들입니다.
func enrollGroups() []string {
	dir := tokenDirectory()
	matches, _ := filepath.Glob(filepath.Join(dir, "enroll-*.token"))
	var out []string
	for _, m := range matches {
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), "enroll-"), ".token"))
	}
	sort.Strings(out)
	return out
}

// askAgentPlan 은 에이전트(클라이언트) 설치에 필요한 값을 묻습니다.
func askAgentPlan(p *prompter, dhcpAvailable bool) (*wizardPlan, error) {
	w := &wizardPlan{command: "install"}
	fmt.Fprintln(p.out, "■ 클라이언트(에이전트) 설치 — 질문에 답하면 점검 후 설치합니다. [ ] 안은 엔터를 쳤을 때 값입니다.")
	fmt.Fprintln(p.out)

	choices := []string{"호스트 주소를 직접 입력", "호스트 목록 파일 (한 줄에 하나)"}
	if dhcpAvailable {
		choices = append(choices, "관리망 DHCP에서 동적 IP를 받은 미등록 호스트 (고정 IP 제외)")
	}
	how, err := p.pick("설치할 호스트를 어떻게 정할까요", choices, 0)
	if err != nil {
		return nil, err
	}
	switch how {
	case 0:
		v, err := p.need("호스트 주소 (여러 대는 공백으로)")
		if err != nil {
			return nil, err
		}
		w.hosts = strings.Fields(v)
	case 1:
		v, err := p.need("호스트 목록 파일 경로")
		if err != nil {
			return nil, err
		}
		w.source = []string{"-hosts-file", v}
	case 2:
		w.source = []string{"-from-dhcp"}
	}

	fmt.Fprintln(p.out)
	accountHelp(p)
	if w.user, err = p.ask("SSH 접속 계정", ""); err != nil {
		return nil, err
	}
	if w.user != "" {
		w.flags = append(w.flags, "-ssh-user", w.user)
	}

	fmt.Fprintln(p.out)
	groups := enrollGroups()
	if len(groups) == 0 {
		return nil, fmt.Errorf("등록 토큰(enroll-<그룹>.token)이 없습니다. 컨트롤러 설치(setup-controller.sh)를 먼저 하세요")
	}
	def := 0
	for i, g := range groups {
		if g == "canary" {
			def = i
		}
	}
	descs := make([]string, len(groups))
	for i, g := range groups {
		descs[i] = g
		switch g {
		case "canary":
			descs[i] += "  (링 1: 새 패치를 먼저 받는 시험 호스트 — 처음엔 1~2대)"
		case "server":
			descs[i] += "  (링 2: 카나리 관찰 후 받는 나머지 호스트)"
		}
	}
	g, err := p.pick("등록 그룹", descs, def)
	if err != nil {
		return nil, err
	}
	w.flags = append(w.flags, "-group", groups[g])
	return w, nil
}
