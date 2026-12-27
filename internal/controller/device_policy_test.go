// 이 파일: PCI 용도 변경과 자동 커널 점프 승인·실행 시 장치 조건을 검증합니다.
package controller

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"kpctl/internal/model"
)

func TestDeviceRolesReplaceAndRequireCompleteMatchingInventory(t *testing.T) {
	s, _ := kernelJumpFixture(t)
	if err := s.store.Update(func(st *State) error {
		h := st.Hosts["node"]
		h.Status.PCIDevices = append(h.Status.PCIDevices, model.PCIDevice{
			Address: "0000:02:00.0", Class: "0x020000", Driver: "ixgbe", Interfaces: []string{"eno2"},
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check := func(want string, count int) {
		t.Helper()
		var body model.StatusResponse
		if err := json.Unmarshal([]byte(callAPI(t, s, "GET", "/api/status", "", 200)), &body); err != nil {
			t.Fatal(err)
		}
		if h := body.Hosts[0]; h.DrainProfile != want || len(h.DeviceRoles) != count {
			t.Fatalf("예상 프로필 %s, 장치 %d개. 실제 %s %v", want, count, h.DrainProfile, h.DeviceRoles)
		}
	}
	const endpoint = "/api/hosts/node"
	check(model.DrainOnly, 1)
	callAPI(t, s, "POST", endpoint, `{"device_roles":{"0000:01:00.0":"host","0000:02:00.0":"rdma"}}`, 200)
	check(model.DrainOnly, 2)
	if kernelJumpReport(t, s, 0, "").Reboot != nil {
		t.Fatal("RDMA 용도에서 자동 승인")
	}
	callAPI(t, s, "POST", endpoint, `{"device_roles":{"0000:01:00.0":"invalid"}}`, 400)
	callAPI(t, s, "POST", endpoint, `{"device_roles":{"0000:04:00.0":"host"}}`, 400)
	check(model.DrainOnly, 2)
	callAPI(t, s, "POST", endpoint, `{"device_roles":{}}`, 200)
	check(model.DrainOnly, 0)
	const hostOnly = `{"device_roles":{"0000:01:00.0":"host","0000:02:00.0":"host"}}`
	path := s.store.path
	s.store.path = filepath.Join(path, "state.json")
	callAPI(t, s, "POST", endpoint, hostOnly, 500)
	s.store.path = path
	check(model.DrainOnly, 0)
	callAPI(t, s, "POST", endpoint, hostOnly, 200)
	var err error
	if s.store, err = OpenStore(path); err != nil {
		t.Fatal(err)
	}
	check(model.Migratable, 2)
	if kernelJumpReport(t, s, 0, "").Reboot == nil {
		t.Fatal("확인한 일반 호스트의 자동 승인 실패")
	}
	callAPI(t, s, "POST", endpoint, `{"device_roles":{}}`, 409)
	check(model.Migratable, 2)
}

func TestAutoJumpRequiresCurrentSafePCIAtApprovalAndClaim(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*model.Host)
	}{
		{"legacy", func(h *model.Host) { h.Status.PCIScanOK = false }},
		{"empty", func(h *model.Host) { h.Status.PCIDevices, h.DeviceRoles = nil, nil }},
		{"unconfigured", func(h *model.Host) { h.DeviceRoles = nil }},
		{"removed", func(h *model.Host) { h.DeviceRoles["0000:03:00.0"] = "host" }},
		{"passthrough", func(h *model.Host) { h.DeviceRoles["0000:01:00.0"] = "passthrough" }},
		{"vfio", func(h *model.Host) { d := &h.Status.PCIDevices[0]; d.VFIO, d.Driver = true, "vfio-pci" }},
		{"unbound", func(h *model.Host) { h.Status.PCIDevices[0].Driver = "" }},
		{"no netdev", func(h *model.Host) { h.Status.PCIDevices[0].Interfaces = nil }},
		{"infiniband", func(h *model.Host) { h.Status.PCIDevices[0].Class = "0x020700" }},
		{"rdma", func(h *model.Host) { h.Status.PCIDevices[0].RDMA = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, before := range []bool{true, false} {
				s, _ := kernelJumpFixture(t)
				var approved *model.RebootApproval
				if !before {
					approved = kernelJumpReport(t, s, 0, "").Reboot
				}
				if err := s.store.Update(func(st *State) error { tc.change(st.Hosts["node"]); return nil }); err != nil {
					t.Fatal(err)
				}
				if before {
					if kernelJumpReport(t, s, 0, "").Reboot != nil {
						t.Fatal("안전하지 않은 PCI 구성으로 자동 승인")
					}
				} else {
					claim := model.RebootClaim{ID: approved.ID, BootID: approved.FromBootID, TargetID: approved.Target.ID, PCIDigest: approved.PCIDigest}
					agentRebootAPI(t, s, "/api/agent/reboot/claim", claim, http.StatusConflict)
				}
			}
		})
	}
}

func TestAutoJumpRejectsChangedOrMissingPCIProof(t *testing.T) {
	s, _ := kernelJumpFixture(t)
	a := kernelJumpReport(t, s, 0, "").Reboot
	claim := model.RebootClaim{ID: a.ID, BootID: a.FromBootID, TargetID: a.Target.ID}
	agentRebootAPI(t, s, "/api/agent/reboot/claim", claim, http.StatusConflict)
	claim.PCIDigest = a.PCIDigest
	if err := s.store.Update(func(st *State) error {
		st.Hosts["node"].Status.PCIDevices[0].Driver = "igb"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	agentRebootAPI(t, s, "/api/agent/reboot/claim", claim, http.StatusConflict)
}
