// 이 파일: 자동 등록한 클라이언트의 DHCP 임대 고정 회귀 시험.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"kpctl/internal/dhcp"
)

func TestEnrolledReservations(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Hour)
	leases := []dhcp.Lease{
		{MAC: "aa:00:00:00:00:01", IP: "10.0.0.11", Expires: now.Add(-time.Minute)}, // 만료된 옛 주소
		{MAC: "aa:00:00:00:00:01", IP: "10.0.0.21", Expires: later, Name: "dhcp-name"},
		{MAC: "aa:00:00:00:00:02", IP: "10.0.0.22", Expires: later}, // 등록이 지워진 호스트
		{MAC: "aa:00:00:00:00:03", IP: "10.0.0.23", Expires: later}, // 인프라
		{MAC: "aa:00:00:00:00:04", IP: "10.0.0.24"},                 // 이미 무기한
		{MAC: "aa:00:00:00:00:05", IP: "10.0.0.25", Expires: later}, // 이미 예약
		{MAC: "aa:00:00:00:00:06", IP: "10.0.0.26", Expires: later}, // 이름이 다른 예약과 겹침
		{MAC: "aa:00:00:00:00:07", IP: "10.0.0.30", Expires: later}, // IP 가 다른 MAC 에 예약됨
		{MAC: "aa:00:00:00:00:08", IP: "10.0.0.28", Expires: later}, // 등록 기록 없음 (아직 미등록)
	}
	existing := []dhcp.Reservation{
		{Raw: "# 직접 쓴 주석"},
		{MAC: "aa:00:00:00:00:05", IP: "10.0.0.25", Name: "node-05", LeaseTime: "infinite"},
		{MAC: "bb:00:00:00:00:01", IP: "10.0.0.30", Name: "printer", LeaseTime: "infinite"},
		{MAC: "bb:00:00:00:00:02", IP: "10.0.0.31", Name: "node-06", LeaseTime: "infinite"},
	}
	done := map[string]string{
		"aa:00:00:00:00:01": "Node-01.mgmt", "aa:00:00:00:00:02": "node-02", "aa:00:00:00:00:03": doneInfra,
		"aa:00:00:00:00:04": "node-04", "aa:00:00:00:00:05": "node-05", "aa:00:00:00:00:06": "node-06",
		"aa:00:00:00:00:07": "node-07", "host:10.0.0.40": "node-40",
	}
	registered := map[string]bool{"node-01": true, "node-04": true, "node-05": true, "node-06": true, "node-07": true, "node-40": true}

	added, skipped := enrolledReservations(leases, existing, done, registered, now)
	want := []dhcp.Reservation{
		{MAC: "aa:00:00:00:00:01", IP: "10.0.0.21", Name: "node-01", LeaseTime: "infinite"},
		{MAC: "aa:00:00:00:00:06", IP: "10.0.0.26", LeaseTime: "infinite"},
	}
	if fmt.Sprint(added) != fmt.Sprint(want) {
		t.Fatalf("새 예약 = %+v", added)
	}
	if len(skipped) != 1 || skipped[0].lease.MAC != "aa:00:00:00:00:07" || !strings.Contains(skipped[0].reason, "10.0.0.30") {
		t.Fatalf("건너뜀 = %+v", skipped)
	}
}

func TestPinEnrolledLeasesWritesAndReloads(t *testing.T) {
	dir := t.TempDir()
	p := dhcpPaths{
		leases: filepath.Join(dir, "dnsmasq.leases"),
		hosts:  filepath.Join(dir, "dhcp-hosts"),
		pid:    filepath.Join(dir, "dnsmasq.pid"),
	}
	done := map[string]string{"aa:00:00:00:00:01": "node-01"}
	registered := map[string]bool{"node-01": true}

	// 관리망 DHCP 를 안 쓰면 예약 파일을 만들지 않음
	if err := pinEnrolledLeases(p, dir, done, registered); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.hosts); !os.IsNotExist(err) {
		t.Fatalf("임대가 없는데 예약 파일이 생김: %v", err)
	}

	expires := time.Now().Add(time.Hour).Unix()
	lease := fmt.Sprintf("%d aa:00:00:00:00:01 10.0.0.21 * 01:aa:00:00:00:00:01\n", expires)
	if err := os.WriteFile(p.leases, []byte(lease), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.hosts, []byte("# 직접 쓴 주석\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.pid, []byte(fmt.Sprint(os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	if err := pinEnrolledLeases(p, dir, done, registered); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hup:
	case <-time.After(5 * time.Second):
		t.Fatal("dnsmasq 에 SIGHUP 을 보내지 않음")
	}
	rs, err := dhcp.ReadReservations(p.hosts)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].Raw != "# 직접 쓴 주석" || rs[1].Line() != "aa:00:00:00:00:01,10.0.0.21,node-01,infinite" {
		t.Fatalf("예약 파일 = %+v", rs)
	}

	// 이미 고정된 호스트는 다시 쓰지 않음
	if err := pinEnrolledLeases(p, dir, done, registered); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hup:
		t.Fatal("바뀐 예약이 없는데 dnsmasq 를 다시 읽게 함")
	case <-time.After(200 * time.Millisecond):
	}
}
