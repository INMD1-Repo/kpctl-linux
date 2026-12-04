// 이 파일: 관리망 DHCP 임대의 고정 예약을 저장하고 dnsmasq에 반영합니다.
package main

import (
	"fmt"
	"strings"
	"time"

	"kpctl/internal/dhcp"
)

// 지정한 임대의 IP를 고정하고 관리망에 즉시 반영합니다.
func dhcpReserve(p dhcpPaths, args []string) error {
	fs := newCommandFlagSet("dhcp reserve", dhcpUsage)
	all := fs.Bool("all", false, "예약 안 된 임대 전부 고정")
	newIP := fs.String("ip", "", "지금 IP 대신 이 IP 로 고정 (호스트 하나일 때만, 다음 갱신 때 바뀜)")
	newName := fs.String("name", "", "호스트가 알려준 이름 대신 이 이름으로 (호스트 하나일 때만)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *all == (fs.NArg() > 0) {
		return fmt.Errorf("대상(IP, MAC, 이름)을 주거나 -all 을 쓰세요 (둘 중 하나만)")
	}
	if (*newIP != "" || *newName != "") && fs.NArg() != 1 {
		return fmt.Errorf("-ip, -name 은 호스트 하나에만 쓸 수 있습니다")
	}
	if *newIP != "" && !dhcp.ValidIPv4(*newIP) {
		return fmt.Errorf("IP 형식이 아닙니다: %s", *newIP)
	}
	if *newName != "" && !dhcp.ValidName(*newName) {
		return fmt.Errorf("이름은 영문 소문자, 숫자, - 만 됩니다 (점 없이): %s", *newName)
	}

	leases, err := dhcp.ReadLeases(p.leases)
	if err != nil {
		return err
	}
	rs, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		return err
	}
	selected, err := leasesToReserve(leases, rs, *all, fs.Args(), time.Now())
	if err != nil {
		return err
	}
	if len(selected) == 0 {
		fmt.Println("예약할 임대가 없습니다 (모두 예약됨)")
		return nil
	}
	added, err := fixedReservations(selected, rs, *newIP, *newName)
	if err != nil {
		return err
	}

	if err := dhcp.WriteReservations(p.hosts, append(rs, added...)); err != nil {
		return err
	}
	for _, n := range added {
		fmt.Printf("고정: %s → %s %s\n", n.MAC, n.IP, n.Name)
	}
	return reloadDNSMasq(p)
}

// 전체 선택이면 아직 예약되지 않은 활성 임대만 고르고 개별 선택이면 입력 순서를 유지합니다.
func leasesToReserve(leases []dhcp.Lease, existing []dhcp.Reservation, all bool, keys []string, now time.Time) ([]dhcp.Lease, error) {
	var selected []dhcp.Lease
	if all {
		for _, lease := range leases {
			if lease.Active(now) && findReservation(existing, lease.MAC) < 0 {
				selected = append(selected, lease)
			}
		}
		return selected, nil
	}
	for _, key := range keys {
		lease, err := findLease(leases, key, now)
		if err != nil {
			return nil, err
		}
		selected = append(selected, lease)
	}
	return selected, nil
}

// 새 예약과 기존 예약의 주소 충돌을 모두 확인한 뒤 한 번에 저장할 목록을 만듭니다.
func fixedReservations(leases []dhcp.Lease, existing []dhcp.Reservation, newIP, newName string) ([]dhcp.Reservation, error) {
	var added []dhcp.Reservation
	for _, lease := range leases {
		reservation := dhcp.Reservation{MAC: lease.MAC, IP: lease.IP, Name: lease.Name, LeaseTime: "infinite"}
		if newIP != "" {
			reservation.IP = newIP
		}
		if newName != "" {
			reservation.Name = newName
		}
		if reservation.Name != "" && !dhcp.ValidName(reservation.Name) {
			return nil, fmt.Errorf("%s 의 이름 %q 는 DNS 이름으로 쓸 수 없습니다. -name 으로 지정하세요", lease.IP, reservation.Name)
		}
		if err := dhcp.CheckConflict(append(existing, added...), reservation); err != nil {
			return nil, err
		}
		added = append(added, reservation)
	}
	return added, nil
}

func dhcpUnreserve(p dhcpPaths, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("사용법: kpctl dhcp unreserve <IP|MAC|이름>...")
	}
	rs, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		return err
	}
	for _, key := range args {
		i := findReservation(rs, key)
		if i < 0 {
			return fmt.Errorf("%s 에 해당하는 예약이 없습니다", key)
		}
		fmt.Printf("예약 해제: %s %s %s\n", rs[i].MAC, rs[i].IP, rs[i].Name)
		rs = append(rs[:i], rs[i+1:]...)
	}
	if err := dhcp.WriteReservations(p.hosts, rs); err != nil {
		return err
	}
	fmt.Println("호스트는 지금 IP 를 임대 만료까지 쓰고, 그 뒤에는 동적 범위에서 새로 받습니다.")
	return reloadDNSMasq(p)
}

// findLease 는 IP, MAC, 이름 중 하나로 활성 임대를 찾습니다.
func findLease(leases []dhcp.Lease, key string, now time.Time) (dhcp.Lease, error) {
	key = strings.ToLower(key)
	for _, l := range leases {
		if l.Active(now) && (l.IP == key || l.MAC == key || (l.Name != "" && strings.ToLower(l.Name) == key)) {
			return l, nil
		}
	}
	return dhcp.Lease{}, fmt.Errorf("%s 에 해당하는 활성 임대가 없습니다 (kpctl dhcp leases 로 확인)", key)
}

// findReservation 은 IP, MAC, 이름 중 하나로 예약을 찾아 위치를 돌려줍니다. 없으면 -1.
func findReservation(rs []dhcp.Reservation, key string) int {
	key = strings.ToLower(key)
	for i, r := range rs {
		if r.MAC != "" && (r.IP == key || r.MAC == key || (r.Name != "" && r.Name == key)) {
			return i
		}
	}
	return -1
}

func reloadDNSMasq(p dhcpPaths) error {
	if err := dhcp.Reload(p.pid); err != nil {
		return fmt.Errorf("예약은 저장했지만 dnsmasq 에 알리지 못했습니다: %w\n  → systemctl reload kpctl-dnsmasq", err)
	}
	fmt.Println("dnsmasq 에 반영했습니다.")
	return nil
}
