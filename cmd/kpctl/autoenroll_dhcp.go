// 이 파일: 자동 등록을 확인한 클라이언트의 관리망 DHCP 임대를 지금 IP 그대로 무기한 고정합니다.
//
// 자동 등록은 동적 임대만 대상으로 삼으므로, 등록한 뒤 고정하지 않으면 컨트롤러가 멈춘 사이 임대가 만료되거나
// 다른 IP 를 받아 관리망 주소가 바뀔 수 있습니다. 매 실행 끝에 등록 기록(enrolled)을 보고 아직 동적 임대인
// 클라이언트를 kpctl dhcp reserve 와 같은 형식(MAC,IP,이름,infinite)으로 예약합니다.
// 예약에 실패한 호스트는 다음 실행에서 다시 시도하고, 같은 실패 안내는 상태가 바뀔 때만 출력합니다.
package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"kpctl/internal/dhcp"
)

// pinSkip 은 고정하지 못한 클라이언트와 그 이유입니다.
type pinSkip struct {
	lease  dhcp.Lease
	reason string
}

// currentLeases 는 MAC 마다 지금 쓰는 활성 임대 하나를 고릅니다 (무기한 또는 만료가 가장 늦은 임대).
func currentLeases(leases []dhcp.Lease, now time.Time) map[string]dhcp.Lease {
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
	return newest
}

// enrolledReservations 는 등록을 확인했고 지금도 등록된 클라이언트 중 아직 동적 임대인 호스트의 새 예약을 만듭니다.
// 이름은 SSH 로 확인한 호스트 이름을 쓰고, DNS 이름으로 쓸 수 없거나 다른 예약과 겹치면 이름 없이 고정합니다.
func enrolledReservations(leases []dhcp.Lease, existing []dhcp.Reservation, done map[string]string,
	registered map[string]bool, now time.Time) ([]dhcp.Reservation, []pinSkip) {
	reservedMAC := map[string]bool{}
	for _, r := range existing {
		if r.MAC != "" {
			reservedMAC[r.MAC] = true
		}
	}
	current := currentLeases(leases, now)
	var candidates []dhcp.Lease
	for mac, hostname := range done {
		lease, ok := current[mac]
		if !ok || hostname == doneInfra || !registered[shortName(hostname)] || !dhcp.ValidMAC(mac) ||
			lease.Expires.IsZero() || reservedMAC[mac] {
			continue
		}
		lease.Name = shortName(hostname)
		candidates = append(candidates, lease)
	}
	sort.Slice(candidates, func(i, j int) bool { return ipLess(candidates[i].IP, candidates[j].IP) })

	var added []dhcp.Reservation
	var skipped []pinSkip
	for _, lease := range candidates {
		all := append(append([]dhcp.Reservation{}, existing...), added...)
		r := dhcp.Reservation{MAC: lease.MAC, IP: lease.IP, LeaseTime: "infinite"}
		if dhcp.ValidName(lease.Name) {
			r.Name = lease.Name
		}
		err := dhcp.CheckConflict(all, r)
		if err != nil && r.Name != "" {
			r.Name = ""
			err = dhcp.CheckConflict(all, r)
		}
		if err != nil {
			skipped = append(skipped, pinSkip{lease: lease, reason: err.Error()})
			continue
		}
		added = append(added, r)
	}
	return added, skipped
}

// pinEnrolledLeases 는 자동 등록한 클라이언트의 동적 임대를 예약 파일에 고정하고 dnsmasq 에 알립니다.
// 관리망 DHCP 를 쓰지 않으면(임대 파일이 없거나 비어 있으면) 아무것도 하지 않습니다.
func pinEnrolledLeases(p dhcpPaths, logDir string, done map[string]string, registered map[string]bool) error {
	leases, err := dhcp.ReadLeases(p.leases)
	if err != nil || len(leases) == 0 {
		return err
	}
	existing, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		return err
	}
	added, skipped := enrolledReservations(leases, existing, done, registered, time.Now())

	skipFile := filepath.Join(logDir, "dhcp-pin-skipped")
	prevSkipped := readWaiting(skipFile)
	nowSkipped := map[string]bool{}
	for _, s := range skipped {
		nowSkipped[s.lease.MAC] = true
		if !prevSkipped[s.lease.MAC] {
			progress(s.lease.IP, "DHCP 고정 건너뜀 (다음 실행 때 다시 시도): "+s.reason)
		}
	}
	writeWaiting(skipFile, nowSkipped)

	if len(added) == 0 {
		return nil
	}
	if err := dhcp.WriteReservations(p.hosts, append(existing, added...)); err != nil {
		return fmt.Errorf("자동 등록 호스트의 DHCP 고정 저장 실패: %w", err)
	}
	for _, r := range added {
		progress(r.IP, fmt.Sprintf("DHCP 고정: %s → %s %s", r.MAC, r.IP, r.Name))
	}
	if err := dhcp.Reload(p.pid); err != nil {
		return fmt.Errorf("DHCP 고정은 저장했지만 dnsmasq 에 알리지 못했습니다: %w (systemctl reload kpctl-dnsmasq)", err)
	}
	return nil
}
