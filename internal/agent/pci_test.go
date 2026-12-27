// 이 파일: 합성 PCI 트리에서 장치 보고와 재부팅 직전의 변경 차단을 검증합니다.
package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

func addPCIFixture(t *testing.T, a *Agent, address, class, driver, network string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(a.cfg.SysfsRoot, "class"), 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(a.cfg.SysfsRoot, "bus/pci/devices", address)
	writeTestFile(t, filepath.Join(dir, "class"), class+"\n")
	if driver != "" {
		if err := os.Symlink("../../../bus/pci/drivers/"+driver, filepath.Join(dir, "driver")); err != nil {
			t.Fatal(err)
		}
	}
	if network != "" {
		if err := os.MkdirAll(filepath.Join(dir, network), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPCIInventoryIncludesVirtioRDMAAndNonNetworkVFIO(t *testing.T) {
	a, _ := newTestAgent(t)
	if _, ok := a.scanPCI(); ok {
		t.Fatal("누락된 sysfs를 정상으로 판단")
	}
	addPCIFixture(t, a, "0000:00:01.0", "0x060100", "", "")
	addPCIFixture(t, a, "0000:00:02.0", "0x020000", "virtio-pci", "virtio0/net/eth0")
	rdma := addPCIFixture(t, a, "0000:00:03.0", "0x020000", "mlx5_core", "net/ens1")
	writeTestFile(t, filepath.Join(rdma, "infiniband/mlx5_0/uevent"), "")
	addPCIFixture(t, a, "0000:00:04.0", "0x020700", "mlx5_vfio_pci", "")
	addPCIFixture(t, a, "0000:00:05.0", "0x030200", "vfio-pci", "")
	addPCIFixture(t, a, "0000:00:06.0", "0x020000", "", "")
	devices, ok := a.scanPCI()
	if !ok || len(devices) != 5 || !slices.Equal(devices[0].Interfaces, []string{"eth0"}) ||
		!devices[1].RDMA || !slices.Equal(devices[1].Interfaces, []string{"ens1"}) || !devices[2].VFIO ||
		!devices[2].RDMA || !devices[3].VFIO || devices[4].Driver != "" {
		t.Fatalf("잘못된 PCI 탐지 %+v (ok=%v)", devices, ok)
	}
	writeTestFile(t, filepath.Join(rdma, "class"), "")
	if _, ok := a.scanPCI(); ok {
		t.Fatal("부분적으로만 읽은 PCI 목록으로 진행")
	}
}

func TestRecheckDrainAfterClaim(t *testing.T) {
	for _, change := range []string{"vfio", "guest", "unreadable", "rdma", "valid", "manual-vfio"} {
		t.Run(change, func(t *testing.T) {
			a, approval, root, _ := rebootAgentFixture(t)
			dir := addPCIFixture(t, a, "0000:01:00.0", "0x020000", "ixgbe", "net/eno1")
			if change != "manual-vfio" && change != "guest" {
				approval.ApprovedBy = model.AutoJumpApprover
				devices, ok := a.scanPCI()
				if !ok {
					t.Fatal("준비한 PCI 목록 읽기 실패")
				}
				approval.PCIDigest = model.PCIDigest(devices)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch change {
				case "vfio", "manual-vfio":
					addPCIFixture(t, a, "0000:02:00.0", "0x030200", "vfio-pci", "")
				case "rdma":
					addRDMAFixture(t, a, filepath.Join(dir, "mlx5_core.rdma.0"))
				case "guest":
					writeTestFile(t, filepath.Join(a.cfg.ProcDir, "123", "cmdline"), "qemu-kvm\x00")
				case "unreadable":
					if err := os.Remove(filepath.Join(dir, "class")); err != nil {
						t.Error(err)
					}
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()
			a.c, _ = client.New(server.URL, "agent-token", "")
			a.maybeReboot(approval)
			_, err := os.Stat(filepath.Join(root, "rebooted"))
			if change == "valid" || change == "manual-vfio" {
				if err != nil || a.st.RebootError != "" {
					t.Fatalf("정상 승인 차단 %v %s", err, a.st.RebootError)
				}
			} else if next, e := a.grubEnv(); e != nil || next != "" || !os.IsNotExist(err) || !strings.Contains(a.st.RebootError, "재부팅 직전") {
				t.Fatalf("승인 이후 변경을 놓침 next=%q error=%s", next, a.st.RebootError)
			}
		})
	}
}

func TestAutoJumpRejectsUnsafeDevicesBeforeClaim(t *testing.T) {
	a, approval, root, claims := rebootAgentFixture(t)
	approval.ApprovedBy = model.AutoJumpApprover
	addPCIFixture(t, a, "0000:01:00.0", "0x020000", "vfio-pci", "")
	devices, ok := a.scanPCI()
	if !ok {
		t.Fatal("PCI 장치 읽기 실패")
	}
	// 컨트롤러가 잘못된 승인까지 발급한 경우라도 현장 검사가 우선입니다.
	approval.PCIDigest = model.PCIDigest(devices)
	a.maybeReboot(approval)
	if _, err := os.Stat(filepath.Join(root, "rebooted")); !os.IsNotExist(err) || *claims != 0 || a.st.RebootError == "" {
		t.Fatal("실제 VFIO 바인딩으로도 자동 점프를 시도함")
	}
}

func TestAbortRebootReportsUnclearedBootChoice(t *testing.T) {
	a, approval, _, _ := rebootAgentFixture(t)
	script := readTrim(a.cfg.GrubEditenvBin)
	writeTestFile(t, a.cfg.GrubEditenvBin, strings.Replace(script, `: > "$1"`, "exit 1", 1))
	writeTestFile(t, a.cfg.RebootHook, "exit 1\n")
	a.maybeReboot(approval)
	if err := a.loadState(); err != nil {
		t.Fatal(err)
	}
	if !a.st.BootChoiceArmed || !strings.Contains(a.st.RebootError, "GRUB 다음 부팅 정리 실패") ||
		!strings.Contains(a.st.RebootError, "재부팅 훅 실패") {
		t.Fatalf("정리 재시도 상태나 원인 누락 %+v", a.st)
	}
}

func addRDMAFixture(t *testing.T, a *Agent, target string) string {
	t.Helper()
	class := filepath.Join(a.cfg.SysfsRoot, "class/infiniband")
	dev := filepath.Join(target, "infiniband/mlx5_0")
	for _, dir := range []string{class, dev} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(dev, filepath.Join(class, "mlx5_0")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dev, "device")
	if err := os.Symlink("../..", link); err != nil {
		t.Fatal(err)
	}
	return link
}

func TestPCIMapsAuxiliaryRoCEAndRejectsUnmappedRDMA(t *testing.T) {
	for _, kind := range []string{"auxiliary", "orphan", "broken", "missing class tree"} {
		t.Run(kind, func(t *testing.T) {
			a, _ := newTestAgent(t)
			addPCIFixture(t, a, "0000:00:01.0", "0x020000", "ixgbe", "net/eno1")
			const bdf = "0000:01:00.0"
			bus := addPCIFixture(t, a, bdf, "0x020000", "mlx5_core", "net/eno2")
			physical := filepath.Join(a.cfg.SysfsRoot, "devices/pci0000:00", bdf)
			if err := os.MkdirAll(filepath.Dir(physical), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(bus, physical); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(physical, bus); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(physical, "mlx5_core.rdma.0")
			if kind == "orphan" {
				// 같은 이름의 디렉터리가 다른 위치에 있어도 실제 PCI 부모가 아닙니다.
				target = filepath.Join(a.cfg.SysfsRoot, "devices/virtual", bdf, "aux")
			}
			link := addRDMAFixture(t, a, target)
			switch kind {
			case "broken":
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			case "missing class tree":
				if err := os.RemoveAll(filepath.Join(a.cfg.SysfsRoot, "class")); err != nil {
					t.Fatal(err)
				}
			}
			devices, ok := a.scanPCI()
			if kind == "auxiliary" {
				if !ok || len(devices) != 2 || devices[0].RDMA || !devices[1].RDMA || devices[1].HostEthernet() {
					t.Fatalf("auxiliary RDMA 연결 오류 %+v (ok=%v)", devices, ok)
				}
			} else if ok || len(devices) != 0 {
				t.Fatalf("불완전한 RDMA 정보를 신뢰함 %+v", devices)
			}
		})
	}
}
