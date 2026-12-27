// 이 파일: 등록된 호스트의 상태와 커널 준비 기록을 정의합니다.
package model

import "time"

// 재부팅 정책
const (
	RebootDrain = "drain" // VM 이 모두 빠진(드레인된) 뒤에만 관리자 승인으로 재부팅
	RebootNever = "never" // 재부팅 요청 자체를 거부
)

// LoadedPatch 는 호스트 커널에 올라가 있는 라이브패치 하나입니다.
// (/sys/kernel/livepatch/<이름>/ 에서 읽음)
type LoadedPatch struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Transition bool   `json:"transition"` // true 면 아직 모든 태스크가 새 코드로 넘어가지 않음
}

// HostStatus 는 에이전트가 주기적으로 보고하는 호스트 상태입니다.
type HostStatus struct {
	PCIScanOK         bool                `json:"pci_scan_ok"`
	PCIDevices        []PCIDevice         `json:"pci_devices,omitempty"`
	CanPrepareNative  bool                `json:"can_prepare_native,omitempty"`
	IdentityError     string              `json:"identity_error,omitempty"`
	Distribution      *DistributionKernel `json:"distribution,omitempty"`
	ModuleSHA256      string              `json:"module_sha256,omitempty"` // 현재 부팅용 설치 사본의 실제 해시; 동일 버전 키 교체 때 기존 보호 유지
	Kernel            string              `json:"kernel"`                  // uname -r
	Firmware          string              `json:"firmware"`                // uefi, bios, unknown
	SecureBoot        string              `json:"secure_boot"`             // on, off, unknown
	Lockdown          string              `json:"lockdown"`                // none, integrity, confidentiality, unknown
	SigEnforce        string              `json:"sig_enforce"`             // on, off, unknown
	SignatureRequired bool                `json:"signature_required"`      // 정책 활성 또는 보안 신호 미확인이면 true
	SecurityWarning   string              `json:"security_warning,omitempty"`
	EnrolledCerts     map[string]string   `json:"enrolled_certs,omitempty"`
	MOKPending        bool                `json:"mok_pending,omitempty"`
	MOKListEmpty      bool                `json:"mok_list_empty,omitempty"` // Successful --list-new, empty, and no per-cert pending.
	MOKImport         *MOKImportResult    `json:"mok_import,omitempty"`
	// KernelSignature: /proc/version_signature. 예: "Ubuntu 6.8.0-85.85-generic 6.8.12"
	// 빌드 서버가 정확한 기준 태그(Ubuntu-6.8.0-85.85)를 고르고 HWE 커널을 가려낼 때 씁니다.
	KernelSignature string               `json:"kernel_signature,omitempty"`
	Version         int                  `json:"version"` // 에이전트가 적용한 패치 버전 (0 = 없음)
	Loaded          []LoadedPatch        `json:"loaded"`
	Tainted         int64                `json:"tainted"` // /proc/sys/kernel/tainted
	Error           string               `json:"error,omitempty"`
	BootID          string               `json:"boot_id,omitempty"`
	BootConfirmedID int                  `json:"boot_confirmed_id,omitempty"` // GRUB 기본값 확정과 준비 기록 정리까지 마친 재부팅 승인 ID
	BootTarget      *BootTarget          `json:"boot_target,omitempty"`
	BootProblem     string               `json:"boot_problem,omitempty"`
	LocalVMCount    *int                 `json:"local_vm_count,omitempty"`
	KernelPrepare   *KernelPrepareStatus `json:"kernel_prepare,omitempty"`
}

// KernelPrepareStatus 는 공식 GA 커널의 디스크 준비 상태입니다. 재부팅 승인이 아닙니다.
type KernelPrepareStatus struct {
	Kernel        string    `json:"kernel"` // 준비를 시작한 실행 커널
	State         string    `json:"state"`  // preparing, failed, prepared
	Error         string    `json:"error,omitempty"`
	AttemptedAt   time.Time `json:"attempted_at"`
	NextAttemptAt time.Time `json:"next_attempt_at,omitempty"`
	// Request: 이 시도를 시작한 관리자 요청 시각. 같은 요청으로는 재시도 대기를 한 번만 건너뜁니다.
	Request time.Time `json:"request,omitempty"`
}

// Host 는 컨트롤러에 등록된 물리 노드입니다.
type Host struct {
	DeviceRoles  map[string]string `json:"device_roles,omitempty"`  // PCI 주소별 host, passthrough, rdma
	DrainProfile string            `json:"drain_profile,omitempty"` // 관리자 상태 응답에서 계산

	Info                *AgentInfo      `json:"info,omitempty"`
	Addr                string          `json:"addr,omitempty"`
	RegisteredFrom      string          `json:"registered_from,omitempty"`
	NativeJumpTrack     string          `json:"native_jump_track,omitempty"`
	NativeLatestVersion string          `json:"native_latest_version,omitempty"` // 관리자 상태 응답용. 확인된 최신 공식 배포판 버전.
	NativeLatestABI     string          `json:"native_latest_abi,omitempty"`     // 관리자 상태 응답용. NativeLatestVersion의 커널 ABI 이름.
	NativeKernelState   string          `json:"native_kernel_state,omitempty"`   // "latest" 또는 "behind"
	TrackKey            string          `json:"track_key,omitempty"`             // Controller-derived key in administrative status.
	ID                  string          `json:"id"`
	Hostname            string          `json:"hostname"`
	ConsoleURL          string          `json:"console_url,omitempty"` // 관리자에게 제공하는 펌웨어 웹 콘솔 주소
	Ring                int             `json:"ring"`
	RebootPolicy        string          `json:"reboot_policy"`
	Cordoned            bool            `json:"cordoned"`          // 신규 VM 배치 차단 중
	VMCount             int             `json:"vm_count"`          // -1 = 모름
	RebootRequestID     int             `json:"reboot_request_id"` // 0 이 아니면 재부팅 승인됨
	RebootApproval      *RebootApproval `json:"reboot_approval,omitempty"`
	RebootResult        *RebootResult   `json:"reboot_result,omitempty"`
	AutoKernelJump      *RebootApproval `json:"auto_kernel_jump,omitempty"` // 마지막 자동 점프 시도; 실패·취소 뒤 자동 반복 방지
	VMCountCheckedAt    time.Time       `json:"vm_count_checked_at,omitempty"`
	// KernelPrepareRequest: 관리자가 이 호스트에 다음 공식 GA 커널 디스크 설치(점프 1단계)를 요청함.
	// 요청한 커널에서만 유효하며, 준비 기록이 생기거나 커널이 바뀌면 지웁니다. 재부팅은 별도 승인.
	KernelPrepareRequest *KernelPrepareRequest `json:"kernel_prepare_request,omitempty"`
	// UpdateNow*: 관리자가 이 호스트만 링보다 먼저 올린 버전 (그 커널에서만 유효, 롤백하면 풀림)
	UpdateNowKernel    string              `json:"update_now_kernel,omitempty"`
	UpdateNowVersion   int                 `json:"update_now_version,omitempty"`
	TokenHash          string              `json:"token_hash,omitempty"`
	RegisteredAt       time.Time           `json:"registered_at"`
	LastSeen           time.Time           `json:"last_seen"`
	Status             HostStatus          `json:"status"`
	MOKRequest         *MOKImportResult    `json:"mok_request,omitempty"` // 관리자 상태 응답용. 요청 ID·키·결과만 표시.
	RolloutEligibility *RolloutEligibility `json:"rollout_eligibility,omitempty"`
}
