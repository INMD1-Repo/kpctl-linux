// 이 파일: 부팅 대상과 재부팅 승인 및 결과 보고를 정의합니다.
package model

import "time"

// BootTarget은 승인할 부팅 파일과 일반 GRUB 항목의 식별 정보를 고정합니다.
type BootTarget struct {
	Track          string `json:"track,omitempty"`
	EntrySHA256    string `json:"entry_sha256,omitempty"`
	FallbackSHA256 string `json:"fallback_sha256,omitempty"`
	ID             string `json:"id"`
	Kernel         string `json:"kernel"`
	PackageVersion string `json:"package_version"`
	Entry          string `json:"entry"`
	ImageSHA256    string `json:"image_sha256"`
	InitrdSHA256   string `json:"initrd_sha256"`
	ConfigSHA256   string `json:"config_sha256"`
	GrubSHA256     string `json:"grub_sha256"`
	FallbackEntry  string `json:"fallback_entry"`
}

// RebootApproval은 출발 부팅과 승인된 목표를 만료 시각에 연결합니다.
type RebootApproval struct {
	PCIDigest    string     `json:"pci_digest,omitempty"` // 자동 승인 당시 장치 목록·바인딩
	ID           int        `json:"id"`
	Target       BootTarget `json:"target"`
	FromBootID   string     `json:"from_boot_id"`
	FromKernel   string     `json:"from_kernel"`
	ApprovedBy   string     `json:"approved_by"`
	ApprovedAt   time.Time  `json:"approved_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
}

// RebootResult는 승인된 재부팅의 최종 상태와 실제 대상 정보를 기록합니다.
type RebootResult struct {
	BootID               string    `json:"boot_id,omitempty"` // 실제로 확인한 새 부팅. 같은 ABI로 다시 부팅한 경우와 구별합니다.
	ID                   int       `json:"id"`
	TargetKernel         string    `json:"target_kernel"`
	TargetPackageVersion string    `json:"target_package_version,omitempty"`
	FromBootID           string    `json:"from_boot_id,omitempty"`
	TargetID             string    `json:"target_id,omitempty"`
	Status               string    `json:"status"` // booted, failed, expired, cancelled
	Detail               string    `json:"detail"`
	At                   time.Time `json:"at"`
}

// RebootRequest는 선택한 대상의 재부팅 승인 또는 취소를 요청합니다.
type RebootRequest struct {
	TargetID string `json:"target_id"`
	Cancel   bool   `json:"cancel"`
}

// RebootClaim은 에이전트가 실행할 재부팅 승인을 현재 부팅 ID 및 대상과 연결합니다.
type RebootClaim struct {
	PCIDigest string `json:"pci_digest,omitempty"`
	ID        int    `json:"id"`
	BootID    string `json:"boot_id"`
	TargetID  string `json:"target_id"`
}
