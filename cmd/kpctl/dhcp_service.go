// 이 파일: dnsmasq 설정을 검증하고 관리망 서비스를 재시작합니다.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const dnsmasqService = "kpctl-dnsmasq"

// dhcpRestart 는 설정을 검사한 뒤 dnsmasq 서비스를 재시작하고, 다시 떴는지 확인합니다.
// 설정이 틀린 채로 재시작하면 관리망 DHCP/DNS 가 멈추므로 검사를 먼저 합니다.
// (서비스의 ExecStartPre 도 같은 검사를 하지만, 그때는 이미 멈춘 뒤입니다)
func dhcpRestart(p dhcpPaths) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root 권한이 필요합니다 (sudo kpctl dhcp restart)")
	}
	if out, err := exec.Command("dnsmasq", "--test", "--conf-file="+p.conf).CombinedOutput(); err != nil {
		return fmt.Errorf("dnsmasq 설정 오류라 재시작하지 않았습니다 (%s):\n%s", p.conf, strings.TrimSpace(string(out)))
	}
	fmt.Printf("설정 검사 통과: %s\n", p.conf)
	if out, err := exec.Command("systemctl", "restart", dnsmasqService).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s 실패: %v %s\n  → journalctl -u %s -n 50", dnsmasqService, err, strings.TrimSpace(string(out)), dnsmasqService)
	}
	// Restart=on-failure 라 바로 죽어도 잠깐은 activating 으로 보이므로 조금 기다렸다가 봅니다.
	time.Sleep(2 * time.Second)
	out, _ := exec.Command("systemctl", "is-active", dnsmasqService).Output()
	if state := strings.TrimSpace(string(out)); state != "active" {
		return fmt.Errorf("%s 상태가 %q 입니다 → journalctl -u %s -n 50", dnsmasqService, state, dnsmasqService)
	}
	fmt.Printf("%s 재시작 완료. 호스트는 임대를 그대로 쓰고, 갱신 때 다시 받습니다.\n", dnsmasqService)
	return nil
}
