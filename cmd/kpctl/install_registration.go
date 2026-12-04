// 이 파일: 설치한 호스트의 컨트롤러 등록을 기다리고 SSH 점검 정보와 대조합니다.
package main

import (
	"fmt"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
)

// 컨트롤러의 현재 시각을 기준으로 호스트나 빌더의 보고를 최근 값으로 인정하는 기간입니다.
const recentReportWindow = 2 * time.Minute

// SSH 이름과 Go 아키텍처 이름을 맞춘 뒤 등록 정보와 다른 필드를 찾습니다.
func registrationDifferences(facts remote.Facts, agent *model.AgentInfo) []string {
	if agent == nil {
		return nil
	}
	arch := facts.Arch
	switch arch {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	}
	var warnings []string
	for _, field := range [][3]string{{"OS", facts.Distro, agent.OS}, {"OS 버전", facts.Release, agent.OSVersion}, {"아키텍처", arch, agent.Arch}, {"커널", facts.Kernel, agent.Kernel}} {
		if field[1] != "" && field[2] != "" && field[1] != field[2] {
			warnings = append(warnings, fmt.Sprintf("%s 불일치 (SSH %q, 등록 %q)", field[0], field[1], field[2]))
		}
	}
	return warnings
}

// waitRegistered 는 호스트가 컨트롤러에 등록되어 최근에 보고했는지 확인합니다.
func waitRegistered(c *client.Client, session *remote.Session, timeout time.Duration) (*model.Host, error) {
	hostname := session.Facts.Hostname
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		status, err := getStatus(c)
		lastErr = err
		if err == nil {
			for _, host := range status.Hosts {
				if host.Hostname != hostname || status.Now.Sub(host.LastSeen) >= recentReportWindow {
					continue
				}
				printHostWarnings(session.Target, registrationDifferences(session.Facts, host.Info))
				return host, nil
			}
			lastErr = fmt.Errorf("컨트롤러에 %s 의 최근 보고가 없습니다 (호스트에서 journalctl -u kpctl-agent 확인)", hostname)
		}
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(2 * time.Second)
	}
}
