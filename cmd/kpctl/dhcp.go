// 이 파일: 관리망 DHCP 명령을 분기하고 임대와 에이전트 등록 현황을 조회합니다.
//
//	kpctl dhcp leases                         임대 목록 + 예약 여부 + 에이전트 등록 여부
//	kpctl dhcp reserve <IP|MAC|이름>...        지금 받은 IP 를 그대로 고정 (무기한)
//	kpctl dhcp reserve -all                   예약 안 된 임대 전부 고정
//	kpctl dhcp unreserve <IP|MAC|이름>...
//	kpctl dhcp restart                        dnsmasq 설정 검사 후 kpctl-dnsmasq 재시작
//
// 파일 위치는 kpctl.env 에서 옵니다 (setup-controller.sh 가 -N 옵션일 때 넣어 줌):
//
//	KPCTL_DHCP_LEASES  /var/lib/kpctl/dnsmasq.leases
//	KPCTL_DHCP_HOSTS   /etc/kpctl/dhcp-hosts
//	KPCTL_DNSMASQ_PID  /run/kpctl-dnsmasq.pid
//
// 실제 파일 처리는 internal/dhcp 패키지에 있습니다.
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/dhcp"
	"kpctl/internal/model"
)

const dhcpUsage = `사용법:
  kpctl dhcp leases
  kpctl dhcp reserve [-ip 새IP] [-name 새이름] <IP|MAC|이름>...
  kpctl dhcp reserve -all
  kpctl dhcp unreserve <IP|MAC|이름>...
  kpctl dhcp restart

  restart 는 /etc/kpctl/dnsmasq.conf 를 먼저 검사하고 kpctl-dnsmasq 서비스를 재시작합니다.
  (예약만 바꿨다면 재시작할 필요 없음 — reserve/unreserve 가 알아서 다시 읽게 합니다)

  reserve 는 호스트가 지금 받은 IP 를 그대로 무기한 고정합니다. 고정된 호스트는 IP 갱신이 필요 없어서
  컨트롤러가 멈춰 있어도 관리망 IP 를 잃지 않습니다. 호스트는 모두 고정하는 것을 권장합니다.

옵션:`

type dhcpPaths struct{ leases, hosts, pid, conf string }

func getDHCPPaths() dhcpPaths {
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return dhcpPaths{
		leases: env("KPCTL_DHCP_LEASES", "/var/lib/kpctl/dnsmasq.leases"),
		hosts:  env("KPCTL_DHCP_HOSTS", "/etc/kpctl/dhcp-hosts"),
		pid:    env("KPCTL_DNSMASQ_PID", "/run/kpctl-dnsmasq.pid"),
		conf:   env("KPCTL_DNSMASQ_CONF", "/etc/kpctl/dnsmasq.conf"),
	}
}

func cmdDHCP(c *client.Client, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("kpctl dhcp leases | reserve | unreserve | restart  (자세히: kpctl dhcp reserve -h)")
	}
	p := getDHCPPaths()
	switch args[0] {
	case "leases":
		return dhcpLeases(c, p)
	case "reserve":
		return dhcpReserve(p, args[1:])
	case "unreserve":
		return dhcpUnreserve(p, args[1:])
	case "restart":
		return dhcpRestart(p)
	}
	return fmt.Errorf("모르는 명령: dhcp %s", args[0])
}

// ── 목록 ──

func dhcpLeases(c *client.Client, p dhcpPaths) error {
	leases, err := dhcp.ReadLeases(p.leases)
	if err != nil {
		return err
	}
	rs, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		return err
	}
	hosts := registeredHosts(c)
	now := time.Now()

	reserved := map[string]bool{}
	for _, r := range rs {
		if r.MAC != "" {
			reserved[r.MAC] = true
		}
	}

	type row struct{ ip, mac, name, lease, res, agent string }
	var rows []row
	seen := map[string]bool{}
	for _, l := range leases {
		if !l.Active(now) {
			continue
		}
		seen[l.MAC] = true
		lease := "고정(무기한)"
		if !l.Expires.IsZero() {
			lease = "남은 " + l.Expires.Sub(now).Round(time.Minute).String()
		}
		rows = append(rows, row{l.IP, l.MAC, l.Name, lease, yes(reserved[l.MAC]), agentState(hosts, l.Name)})
	}
	for _, r := range rs { // 예약은 있지만 지금 임대가 없는 호스트 (꺼져 있거나 아직 안 붙음)
		if r.MAC != "" && !seen[r.MAC] {
			rows = append(rows, row{r.IP, r.MAC, r.Name, "임대 없음", "예", agentState(hosts, r.Name)})
		}
	}
	if len(rows) == 0 {
		fmt.Println("(관리망에서 IP 를 받은 호스트가 없습니다)")
		return nil
	}
	sort.Slice(rows, func(i, j int) bool { return ipLess(rows[i].ip, rows[j].ip) })

	tw := newTable()
	fmt.Fprintln(tw, "IP\tMAC\t이름\t임대\t예약\t에이전트")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ip, r.mac, dash(r.name), r.lease, r.res, r.agent)
	}
	return tw.Flush()
}

// registeredHosts 는 컨트롤러에 등록된 호스트를 이름(소문자, 도메인 없이)으로 찾을 수 있게 돌려줍니다.
// 컨트롤러에 연결할 수 없으면 빈 맵입니다 (DHCP 목록 자체는 보여줄 수 있도록).
func registeredHosts(c *client.Client) map[string]*model.Host {
	out := map[string]*model.Host{}
	st, err := getStatus(c)
	if err != nil {
		fmt.Fprintf(os.Stderr, "경고: 컨트롤러에서 등록 정보를 가져오지 못했습니다: %v\n", err)
		return out
	}
	for _, h := range st.Hosts {
		out[shortName(h.Hostname)] = h
	}
	return out
}

func agentState(hosts map[string]*model.Host, name string) string {
	if h := hosts[shortName(name)]; name != "" && h != nil {
		return fmt.Sprintf("등록 (링 %d, v%d)", h.Ring, h.Status.Version)
	}
	return "-"
}

func shortName(n string) string {
	n = strings.ToLower(n)
	if i := strings.IndexByte(n, '.'); i >= 0 {
		n = n[:i]
	}
	return n
}

// installLeases 는 설치에 쓸 동적 임대와 명시한 호스트를 모읍니다.
func (p dhcpPaths) installLeases(listed []string, now time.Time) ([]dhcp.Lease, error) {
	leases, err := dhcp.ReadLeases(p.leases)
	if err != nil {
		return nil, err
	}
	if len(leases) == 0 {
		return listedLeases(listed, nil), nil
	}
	reservations, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		return nil, err
	}
	reservedMAC, reservedIP := map[string]bool{}, map[string]bool{}
	for _, r := range reservations {
		if r.MAC != "" {
			reservedMAC[r.MAC] = true
			reservedIP[r.IP] = true
		}
	}
	// 같은 MAC의 이전 주소로 접속하지 않도록 현재 임대를 먼저 고릅니다.
	newest := map[string]dhcp.Lease{}
	for _, l := range leases {
		if !l.Active(now) {
			continue
		}
		old, seen := newest[l.MAC]
		if !seen || l.Expires.IsZero() || (!old.Expires.IsZero() && l.Expires.After(old.Expires)) {
			newest[l.MAC] = l
		}
	}
	explicit := map[string]bool{}
	for _, host := range listed {
		explicit[host] = true
	}
	var targets []dhcp.Lease
	for _, l := range newest {
		fixed := l.Expires.IsZero() || reservedMAC[l.MAC] || reservedIP[l.IP]
		if !fixed || explicit[l.IP] {
			targets = append(targets, l)
		}
	}
	// 목록 파일에 남은 옛 DHCP 주소가 수동 호스트로 다시 추가되지 않게 합니다.
	return append(targets, listedLeases(listed, leases)...), nil
}

// dhcpInstallTargets 는 동적 임대 중 아직 컨트롤러에 등록되지 않은 호스트의 IP 목록입니다.
// (kpctl install -from-dhcp, kpctl ssh-key copy -from-dhcp 가 사용)
func dhcpInstallTargets(c *client.Client) (targets []string, registered int, err error) {
	leases, err := getDHCPPaths().installLeases(nil, time.Now())
	if err != nil {
		return nil, 0, err
	}
	hosts := registeredHosts(c)
	for _, l := range leases {
		if l.Name != "" && hosts[shortName(l.Name)] != nil {
			registered++
			continue
		}
		targets = append(targets, l.IP)
	}
	sort.Slice(targets, func(i, j int) bool { return ipLess(targets[i], targets[j]) })
	return targets, registered, nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ipLess 는 IPv4 주소를 숫자 순서로 비교합니다 (10.0.0.9 < 10.0.0.10).
func ipLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if len(pa[i]) != len(pb[i]) {
			return len(pa[i]) < len(pb[i])
		}
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}
