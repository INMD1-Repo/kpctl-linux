// 이 파일: DHCP 임대와 호스트 목록에서 등록할 대상과 카나리 커널을 찾습니다.
package main

import (
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"kpctl/internal/dhcp"
	"kpctl/internal/model"
)

// 호스트 파일과 관리망에서 미등록·미제외 대상을 찾습니다.
func loadAutoenrollTargets(r *remoteFlags, hosts []*model.Host, ignoreFile string) ([]dhcp.Lease, error) {
	// DHCP 를 안 쓰는 환경: 호스트 목록 파일의 주소도 대상으로 (파일이 없으면 건너뜀)
	if r.hostsFile == "" {
		r.hostsFile = defaultAutoenrollHosts()
	}
	listed, err := readHostsFile(r.hostsFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	leases, err := getDHCPPaths().installLeases(listed, time.Now())
	if err != nil {
		return nil, err
	}
	ignore, err := readIgnoreFile(ignoreFile)
	if err != nil {
		return nil, err
	}
	return autoenrollTargets(leases, hosts, ignore), nil
}

// 호스트의 짧은 이름으로 이미 등록된 대상을 확인합니다.
func registeredHostNames(hosts []*model.Host) map[string]bool {
	registered := map[string]bool{}
	for _, h := range hosts {
		registered[shortName(h.Hostname)] = true
	}
	return registered
}

// autoenrollTargets 는 설치 후보 중 이미 등록되었거나 제외된 호스트를 빼고 IP 순서로 돌려줍니다.
func autoenrollTargets(leases []dhcp.Lease, hosts []*model.Host, ignore map[string]bool) []dhcp.Lease {
	registered := registeredHostNames(hosts)
	var out []dhcp.Lease
	for _, lease := range leases {
		name := shortName(lease.Name)
		if ignore[lease.IP] || ignore[lease.MAC] || (name != "" && (ignore[name] || registered[name])) {
			continue
		}
		out = append(out, lease)
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	return out
}

// canaryKernels 는 첫 번째 링(카나리) 호스트가 이미 있는 커널 목록입니다.
func canaryKernels(hosts []*model.Host) map[string]bool {
	first := 0
	for _, h := range hosts {
		if first == 0 || h.Ring < first {
			first = h.Ring
		}
	}
	out := map[string]bool{}
	for _, h := range hosts {
		if h.Ring == first {
			out[h.Status.Kernel] = true
		}
	}
	return out
}

// readIgnoreFile 은 제외 목록을 소문자로 읽습니다. 파일이 없으면 빈 목록입니다.
func readIgnoreFile(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return out, nil
	}
	lines, err := readHostsFile(path)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		out[strings.ToLower(l)] = true
	}
	return out, nil
}

// defaultAutoenrollHosts 는 DHCP 를 안 쓰는 환경에서 자동 설치 대상을 적는 파일입니다 (KPCTL_AUTOENROLL_HOSTS 로 바꿈).
func defaultAutoenrollHosts() string {
	if p := os.Getenv("KPCTL_AUTOENROLL_HOSTS"); p != "" {
		return p
	}
	return "/etc/kpctl/autoenroll-hosts"
}

// listedLeases 는 호스트 목록 파일의 주소를 임대처럼 바꿉니다. 이미 DHCP 임대에 있는 IP 는 뺍니다.
// MAC 칸에는 "host:<주소>" 를 넣어 키 대기·등록 기록의 열쇠로 씁니다. 이름으로 적었으면 접속 전에 등록 여부를 압니다.
func listedLeases(listed []string, leases []dhcp.Lease) []dhcp.Lease {
	inDHCP := map[string]bool{}
	for _, l := range leases {
		inDHCP[l.IP] = true
	}
	var out []dhcp.Lease
	for _, a := range unique(listed) {
		if inDHCP[a] {
			continue
		}
		l := dhcp.Lease{MAC: "host:" + a, IP: a}
		if net.ParseIP(a) == nil {
			l.Name = a
		}
		out = append(out, l)
	}
	return out
}

// skipDone 은 지난 실행에서 등록을 확인했고 지금도 등록돼 있는 대상, 인프라 서버·시험 VM 으로 확인한 대상을 뺍니다.
// 등록이 지워진 호스트(kpctl host delete)는 다시 대상이 됩니다.
func skipDone(targets []dhcp.Lease, done map[string]string, hosts []*model.Host) []dhcp.Lease {
	registered := registeredHostNames(hosts)
	var out []dhcp.Lease
	for _, lease := range targets {
		if hostname := done[lease.MAC]; hostname == doneInfra || hostname == doneTestVM || (hostname != "" && registered[shortName(hostname)]) {
			continue
		}
		out = append(out, lease)
	}
	return out
}
