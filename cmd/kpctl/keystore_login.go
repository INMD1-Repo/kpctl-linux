// 이 파일: 대상 호스트에 접속할 수 있는 SSH 계정과 저장된 키 조합을 찾습니다.
package main

import (
	"path/filepath"
	"strings"

	"kpctl/internal/remote"
)

// loginCandidates 는 시도할 (계정, 키) 조합입니다.
// 첫째는 base 그대로(컨트롤러 키 + KPCTL_SSH_USER), 다음은 컨트롤러 키 + ssh-key copy 가 기억한 계정,
// 그 다음은 저장한 키를 계정별로 묶은 것입니다.
// 같은 계정의 키는 한 번의 접속에서 ssh 가 차례로 시도하므로 하나로 묶습니다.
func loginCandidates(base *remote.SSH, keys []string) []remote.SSH {
	out := []remote.SSH{*base}
	// ssh-key copy <계정> 으로 컨트롤러 키를 다른 계정에도 넣었으면 그 계정도 시도
	for _, user := range rememberedUsers(base.KeyFile) {
		if user != base.User {
			candidate := *base
			candidate.User = user
			out = append(out, candidate)
		}
	}
	byUser := map[string][]string{}
	var order []string
	for _, key := range keys {
		user := keyUser(key)
		if user == "" {
			user = base.User
		}
		if _, ok := byUser[user]; !ok {
			order = append(order, user)
		}
		byUser[user] = append(byUser[user], key)
	}
	for _, user := range order {
		candidate := *base
		candidate.User = user
		candidate.KeyFile = byUser[user][0]
		candidate.ExtraKeys = byUser[user][1:]
		out = append(out, candidate)
	}
	return out
}

// pickLogin 은 host 에 로그인되는 (계정, 키) 조합을 찾습니다.
// 로그인되면 그 설정을 돌려주고, 안 되면 가장 의미 있는 실패(호스트 키 오류 > 키 없음 > 접속 안 됨)를 돌려줍니다.
// 시험 VM 전용 키는 kpctl testvm setup 만 쓰므로 빼고 시도합니다.
func pickLogin(base *remote.SSH, host string) (*remote.SSH, keyState, string) {
	return pickLoginWith(base, host, serverKeys())
}

// pickClientLogin 은 클라이언트 키(컨트롤러 키 + 빌드 서버·시험 VM 전용이 아닌 저장 키)로만 로그인해 봅니다.
// 에이전트 자동 설치 조건: "등록한 클라이언트 키로 들어가지는 호스트".
func pickClientLogin(base *remote.SSH, host string) (*remote.SSH, keyState, string) {
	return pickLoginWith(base, host, clientKeys())
}

func pickLoginWith(base *remote.SSH, host string, keys []string) (*remote.SSH, keyState, string) {
	worst, detail := keyUnreachable, ""
	rank := map[keyState]int{keyUnreachable: 0, keyMissing: 1, keyError: 2}
	for i, c := range loginCandidates(base, keys) {
		c := c
		state, d := probeKey(&c, host)
		if state == keyOK {
			return &c, keyOK, ""
		}
		if state == keyUnreachable && i == 0 {
			return nil, state, d // 접속 자체가 안 되면 다른 키를 시도해도 같음
		}
		if detail == "" || rank[state] > rank[worst] {
			worst, detail = state, d
		}
	}
	return nil, worst, detail
}

// loginDesc 는 로그에 남길 "계정 / 키" 설명입니다.
func loginDesc(s *remote.SSH) string {
	u := s.User
	if u == "" {
		u = "(ssh 기본)"
	}
	keys := s.Keys()
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = filepath.Base(k)
	}
	return u + " / " + strings.Join(names, ",")
}
