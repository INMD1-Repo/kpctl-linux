// 이 파일: 자동 등록의 키 대기 목록과 이전 실행에서 확인한 호스트를 보관합니다.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// readWaiting / writeWaiting 은 지난 실행에서 "키 대기" 였던 MAC 목록을 보관합니다 (안내를 한 번만 출력하려고).
func readWaiting(path string) map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Fields(string(data)) {
		out[l] = true
	}
	return out
}

func writeWaiting(path string, m map[string]bool) {
	var ls []string
	for k := range m {
		ls = append(ls, k)
	}
	sort.Strings(ls)
	data := strings.Join(ls, "\n")
	if data != "" {
		data += "\n"
	}
	_ = os.WriteFile(path, []byte(data), 0o600)
}

// doneInfra 는 컨트롤러·빌드 서버라 설치하지 않는 대상의 표시입니다.
const doneInfra = "@infra"

// doneTestVM 은 kpctl testvm setup 으로 준비한 시험 VM 이라 설치하지 않는 대상의 표시입니다 (시험 VM 은 수동으로만 설정).
const doneTestVM = "@testvm"

// readDone / writeDone 은 "대상 열쇠(MAC 또는 host:주소) 호스트이름" 줄을 보관합니다.
func readDone(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			out[f[0]] = f[1]
		}
	}
	return out
}

func writeDone(path string, m map[string]string) {
	var ls []string
	for k, v := range m {
		ls = append(ls, k+" "+v)
	}
	sort.Strings(ls)
	data := strings.Join(ls, "\n")
	if data != "" {
		data += "\n"
	}
	_ = os.WriteFile(path, []byte(data), 0o600)
}

func readEnrollToken(group string) (string, error) {
	path := filepath.Join(tokenDirectory(), "enroll-"+group+".token")
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("등록 토큰: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(token) < minimumInstallTokenLength {
		return "", fmt.Errorf("등록 토큰이 너무 짧습니다 (%s)", path)
	}
	return token, nil
}
