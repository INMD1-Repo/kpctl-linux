// 이 파일: PCI 장치의 실제 바인딩과 관리자가 정한 용도로 자동 점프 가능 여부를 판단합니다.
package model

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	DrainOnly        = "drain-only"
	Migratable       = "migratable"
	AutoJumpApprover = "auto-kernel-jump"
)

// PCIDevice는 PCI 네트워크 기능 또는 VFIO에 바인딩한 장치 한 개입니다.
type PCIDevice struct {
	Address    string   `json:"address"`
	Interfaces []string `json:"interfaces"`
	Class      string   `json:"class"`
	Driver     string   `json:"driver"`
	VFIO       bool     `json:"vfio"`
	RDMA       bool     `json:"rdma"`
}

var pciAddress = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]$`)
var pciClass = regexp.MustCompile(`^0x[0-9a-f]{6}$`)

// ValidPCIIdentity는 sysfs의 표준 PCI 주소와 24비트 클래스 표기를 확인합니다.
func ValidPCIIdentity(address, class string) bool {
	return pciAddress.MatchString(address) && pciClass.MatchString(class)
}

// VFIODriver는 vfio-pci와 mlx5_vfio_pci 등 장치 전용 드라이버도 확인합니다.
func VFIODriver(driver string) bool { return strings.Contains(driver, "vfio") }

// ValidPCIDevices는 형식이 잘못됐거나 주소가 중복된 보고를 거부합니다.
func ValidPCIDevices(devices []PCIDevice) bool {
	seen := make(map[string]bool, len(devices))
	for _, d := range devices {
		if !ValidPCIIdentity(d.Address, d.Class) || seen[d.Address] ||
			d.VFIO != VFIODriver(d.Driver) || (!d.VFIO && !strings.HasPrefix(d.Class, "0x02")) ||
			len(d.Driver) > 128 || strings.ContainsAny(d.Driver, "/\n\r\t") {
			return false
		}
		for _, name := range d.Interfaces {
			if name == "" || len(name) > 15 || strings.ContainsAny(name, "/\n\r\t") {
				return false
			}
		}
		seen[d.Address] = true
	}
	return true
}

// PCIDigest는 주소순 장치, 바인딩과 인터페이스를 자동 승인 시점에 고정합니다.
func PCIDigest(devices []PCIDevice) string {
	data, _ := json.Marshal(devices)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// HostEthernet은 VFIO·RDMA가 아닌, 실제 드라이버와 네트워크 인터페이스를 확인한 장치입니다.
func (d PCIDevice) HostEthernet() bool {
	return !d.VFIO && !d.RDMA && strings.HasPrefix(d.Class, "0x0200") && d.Driver != "" && len(d.Interfaces) > 0
}

// DeviceProfile은 모든 Ethernet NIC를 호스트용으로 명시한 경우에만 자동 점프를 허용합니다.
// VM 이전 자체는 외부 스케줄러의 책임입니다.
func (h *Host) DeviceProfile() string {
	devices := h.Status.PCIDevices
	if !h.Status.PCIScanOK || len(devices) == 0 || len(h.DeviceRoles) != len(devices) || !ValidPCIDevices(devices) {
		return DrainOnly
	}
	for _, d := range devices {
		if h.DeviceRoles[d.Address] != "host" || !d.HostEthernet() {
			return DrainOnly
		}
	}
	return Migratable
}
