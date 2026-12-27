// 이 파일: sysfs에서 PCI 네트워크 장치와 VFIO 바인딩을 읽습니다. 장치 설정은 바꾸지 않습니다.
package agent

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"kpctl/internal/model"
)

// scanPCI는 읽기 오류, 열거 중 장치 추가·제거 또는 바인딩 변경 시 불완전한 결과를 폐기합니다.
func (a *Agent) scanPCI() ([]model.PCIDevice, bool) {
	rdma, ok := a.rdmaLinks()
	if !ok {
		return nil, false
	}
	root := filepath.Join(a.cfg.SysfsRoot, "bus/pci/devices")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, false
	}
	var devices []model.PCIDevice
	drivers := make([]string, len(entries))
	for i, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		class := readTrim(filepath.Join(dir, "class"))
		driver, err := pciDriver(dir)
		if err != nil || !model.ValidPCIIdentity(entry.Name(), class) {
			return nil, false
		}
		drivers[i] = driver
		vfio := model.VFIODriver(driver)
		if !strings.HasPrefix(class, "0x02") && !vfio {
			continue
		}
		d := model.PCIDevice{Address: entry.Name(), Class: class, Driver: driver, VFIO: vfio, Interfaces: []string{}}
		if _, err := os.Stat(filepath.Join(dir, "infiniband")); err == nil || strings.HasPrefix(class, "0x0207") {
			d.RDMA = true
		} else if !os.IsNotExist(err) {
			return nil, false
		}
		// virtio-net은 PCI 기능 바로 아래가 아니라 virtioN/net에 인터페이스를 둡니다.
		paths := []string{filepath.Join(dir, "net")}
		if driver == "virtio-pci" {
			children, err := os.ReadDir(dir)
			if err != nil {
				return nil, false
			}
			for _, child := range children {
				if strings.HasPrefix(child.Name(), "virtio") {
					paths = append(paths, filepath.Join(dir, child.Name(), "net"))
				}
			}
		}
		for _, path := range paths {
			names, err := os.ReadDir(path)
			if err != nil && !os.IsNotExist(err) {
				return nil, false
			}
			for _, n := range names {
				d.Interfaces = append(d.Interfaces, n.Name())
			}
		}
		slices.Sort(d.Interfaces)
		devices = append(devices, d)
	}
	if !matchRDMA(root, devices, rdma) {
		return nil, false
	}
	latest, err := os.ReadDir(root)
	if err != nil || len(latest) != len(entries) || !model.ValidPCIDevices(devices) {
		return nil, false
	}
	for i, entry := range latest {
		driver, err := pciDriver(filepath.Join(root, entry.Name()))
		if err != nil || entry.Name() != entries[i].Name() || driver != drivers[i] {
			return nil, false
		}
	}
	current, ok := a.rdmaLinks()
	if !ok || !maps.Equal(rdma, current) {
		return nil, false
	}
	return devices, true
}

// rdmaLinks는 mlx5 등의 auxiliary 장치도 포함해 RDMA 클래스의 실제 장치 경로를 읽습니다.
func (a *Agent) rdmaLinks() (map[string]string, bool) {
	root := filepath.Join(a.cfg.SysfsRoot, "class/infiniband")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		// RDMA 클래스가 등록되지 않은 호스트에서는 이 디렉터리 자체가 없습니다.
		// 끊어진 링크나 class 트리 전체가 누락된 경우에는 판단을 보류합니다.
		_, linkErr := os.Lstat(root)
		parent, parentErr := os.Stat(filepath.Dir(root))
		return nil, os.IsNotExist(linkErr) && parentErr == nil && parent.IsDir()
	}
	if err != nil {
		return nil, false
	}
	links := make(map[string]string, len(entries))
	for _, entry := range entries {
		path, err := filepath.EvalSymlinks(filepath.Join(root, entry.Name(), "device"))
		if err != nil {
			return nil, false
		}
		links[entry.Name()] = path
	}
	return links, true
}

// matchRDMA는 이름이 아닌 실제 PCI 경로로 매핑합니다. 소프트웨어 RDMA 등
// 어느 PCI 기능의 장치인지 판정할 수 없으면 호스트의 자동 점프를 차단합니다.
func matchRDMA(root string, devices []model.PCIDevice, links map[string]string) bool {
	if len(links) == 0 {
		return true
	}
	parents := make(map[string]int, len(devices))
	for i, d := range devices {
		path, err := filepath.EvalSymlinks(filepath.Join(root, d.Address))
		if err != nil {
			return false
		}
		parents[path] = i
	}
	for _, path := range links {
		for {
			if i, found := parents[path]; found {
				devices[i].RDMA = true
				break
			}
			parent := filepath.Dir(path)
			if parent == path {
				return false
			}
			path = parent
		}
	}
	return true
}

func pciDriver(dir string) (string, error) {
	target, err := os.Readlink(filepath.Join(dir, "driver"))
	if os.IsNotExist(err) {
		return "", nil // 바인딩하지 않은 기능도 존재합니다.
	}
	return filepath.Base(target), err
}

// matchesJumpDevices는 수동 드레인을 허용하고 자동 승인은 같은 장치 구성에서만 실행합니다.
func (a *Agent) matchesJumpDevices(approval *model.RebootApproval) bool {
	if approval.ApprovedBy != model.AutoJumpApprover {
		return true
	}
	devices, ok := a.scanPCI()
	if !ok || len(devices) == 0 || model.PCIDigest(devices) != approval.PCIDigest {
		return false
	}
	for _, d := range devices {
		if !d.HostEthernet() {
			return false
		}
	}
	return true
}
