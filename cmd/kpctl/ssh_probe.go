// 이 파일: SSH 로그인 시도의 실패 원인을 분류해 대기와 재시도를 결정합니다.
package main

import (
	"strings"
	"time"

	"kpctl/internal/remote"
)

type keyState int

const (
	keyOK          keyState = iota
	keyMissing              // 호스트가 컨트롤러 키를 받아 주지 않음 → 등록될 때까지 대기
	keyUnreachable          // 접속 자체가 안 됨 (부팅 중, sshd 아직 안 뜸 등) → 대기
	keyError                // 그 밖의 오류 (호스트 키 바뀜 등) → 실패로 보고
)

// probeKey 는 컨트롤러 키로 BatchMode 로그인을 해 봅니다.
func probeKey(ssh *remote.SSH, host string) (keyState, string) {
	probe := *ssh
	probe.Timeout = 30 * time.Second
	out, err := probe.Run(host, "true", "")
	if err == nil {
		return keyOK, ""
	}
	return classifyProbe(out, err)
}

// classifyProbe 는 ssh 실패 출력을 보고 대기할지 실패로 볼지 정합니다.
func classifyProbe(out string, err error) (keyState, string) {
	o := strings.ToLower(out)
	switch {
	case strings.Contains(o, "host identification has changed"), strings.Contains(o, "host key verification failed"):
		return keyError, "호스트 키가 known_hosts 와 다릅니다 (재설치한 서버면 ssh-keygen -R <IP> -f $KPCTL_SSH_KNOWN_HOSTS)"
	case strings.Contains(o, "permission denied"), strings.Contains(o, "too many authentication failures"):
		return keyMissing, "컨트롤러 키·저장한 키 모두 로그인 안 됨 (kpctl ssh-key add 로 관리자 키 저장, 또는 ssh-key copy 로 등록하면 자동 설치)"
	case strings.Contains(o, "connection refused"), strings.Contains(o, "timed out"), strings.Contains(o, "no route to host"),
		strings.Contains(o, "connection reset"), strings.Contains(o, "connection closed"), strings.Contains(o, "시간 초과"):
		return keyUnreachable, "SSH 접속 안 됨 (부팅 중이거나 sshd 가 아직 안 뜸)"
	}
	return keyError, firstLine(err) + " " + strings.TrimSpace(lastLine(out))
}
