// 이 파일: 에이전트 등록과 상태 보고 및 커널 관리 요청을 정의합니다.
package model

import "time"

// KernelPrepareRequest 는 관리자의 수동 커널 준비 요청 기록입니다.
type KernelPrepareRequest struct {
	FromTrack   string    `json:"from_track,omitempty"`
	TargetTrack string    `json:"target_track,omitempty"`
	Kernel      string    `json:"kernel"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
}

// PrepareKernelBody 는 POST /api/hosts/{id}/prepare-kernel 본문입니다.
type PrepareKernelBody struct {
	FromTrack   string `json:"from_track,omitempty"`
	TargetTrack string `json:"target_track,omitempty"`
	Kernel      string `json:"kernel"` // 화면에서 본 현재 커널 (바뀌었으면 거부)
	Cancel      bool   `json:"cancel"`
}

// UpdateNowRequest 는 POST /api/hosts/{id}/update-now 본문입니다 (비워도 됨).
type UpdateNowRequest struct {
	Cancel  bool   `json:"cancel"`
	Kernel  string `json:"kernel,omitempty"`  // 확인창에서 검토한 커널 (이전 클라이언트는 생략 가능)
	Version int    `json:"version,omitempty"` // 확인창에서 검토한 최신 승인 버전
}

// 등록과 보고에 포함되는 자유 텍스트의 최대 크기입니다. 단위는 UTF-8 바이트입니다.
const (
	AgentPrettyNameMaxBytes      = 128
	AgentKernelSignatureMaxBytes = 256
	AgentKernelVersionMaxBytes   = 256
	AgentIdentityErrorMaxBytes   = 512
)

// AgentInfo는 등록과 정기 보고 시점에 실행 중인 호스트의 식별 정보를 담습니다.
type AgentInfo struct {
	MachineID       string              `json:"machine_id,omitempty"` // HMAC-SHA256 with machine-id as key and "kpctl-agent" as message.
	OS              string              `json:"os,omitempty"`
	OSVersion       string              `json:"os_version,omitempty"`
	Codename        string              `json:"codename,omitempty"`
	PrettyName      string              `json:"pretty_name,omitempty"`
	Arch            string              `json:"arch,omitempty"`
	Kernel          string              `json:"kernel,omitempty"`
	KernelSignature string              `json:"kernel_signature,omitempty"`
	KernelVersion   string              `json:"kernel_version,omitempty"`
	Distribution    *DistributionKernel `json:"distribution,omitempty"`
	IdentityError   string              `json:"identity_error,omitempty"`
	AgentVersion    string              `json:"agent_version,omitempty"`
	AgentCommit     string              `json:"agent_commit,omitempty"`
	Firmware        string              `json:"firmware,omitempty"`
	SecureBoot      string              `json:"secure_boot,omitempty"`
	Virt            string              `json:"virt,omitempty"`
}

// RegisterRequest는 등록 토큰과 호스트 식별 정보를 전달합니다.
type RegisterRequest struct {
	Info        *AgentInfo `json:"info,omitempty"`
	EnrollToken string     `json:"enroll_token"`
	Hostname    string     `json:"hostname"`
	Kernel      string     `json:"kernel"`
}

// RegisterResponse는 이후 보고에 사용할 호스트 ID와 토큰을 돌려줍니다.
type RegisterResponse struct {
	Warning   string `json:"warning,omitempty"`
	HostID    string `json:"host_id"`
	HostToken string `json:"host_token"`
}

// ReportRequest는 현재 커널 상태와 이전 재부팅 요청의 처리 상황을 보고합니다.
type ReportRequest struct {
	Info           *AgentInfo `json:"info,omitempty"`
	AutoImportCert bool       `json:"auto_import_cert,omitempty"`
	ManualMOK      bool       `json:"manual_mok,omitempty"` // Explicit per-host opt-out from fleet enrollment.
	Status         HostStatus `json:"status"`
	LastRebootID   int        `json:"last_reboot_id"` // 에이전트가 마지막으로 실행한 재부팅 요청 번호
	RebootError    string     `json:"reboot_error,omitempty"`
}

// DesiredPatch 는 컨트롤러가 "이 호스트는 이 버전이어야 한다"고 알려주는 값입니다.
// Version 이 0 이면 우리 패치를 모두 내려야 합니다.
type DesiredPatch struct {
	Track      string `json:"track,omitempty"`
	Blocked    bool   `json:"blocked,omitempty"`
	Warning    string `json:"warning,omitempty"`
	Version    int    `json:"version"`
	ModuleName string `json:"module_name,omitempty"`
	URL        string `json:"url,omitempty"` // 컨트롤러 기준 상대 경로 (/artifacts/...)
	SHA256     string `json:"sha256,omitempty"`
}

// ReportResponse는 다음 패치 목표와 커널 준비·재부팅 승인 및 서명 관련 요청을 전달합니다.
type ReportResponse struct {
	PrepareDistribution   *DistributionProof `json:"prepare_distribution,omitempty"`
	SigningCerts          []SigningCert      `json:"signing_certs,omitempty"`
	MOKImport             *MOKImportRequest  `json:"mok_import,omitempty"`
	Desired               DesiredPatch       `json:"desired"`
	PrepareKernel         bool               `json:"prepare_kernel,omitempty"`           // 공식 GA 커널 설치만 요청, 재부팅은 별도 승인
	PrepareKernelTargetID string             `json:"prepare_kernel_target_id,omitempty"` // 검증한 기존 준비 기록의 갱신 허용 ID
	PrepareKernelRequest  *time.Time         `json:"prepare_kernel_request,omitempty"`   // 관리자 요청 시각: 원인을 고친 뒤 재시도 대기 없이 바로 다시 시도
	RebootID              int                `json:"reboot_id"`                          // 이전 호환 필드. 항상 0, scoped Reboot 승인만 실행
	Reboot                *RebootApproval    `json:"reboot,omitempty"`
	RebootResult          *RebootResult      `json:"reboot_result,omitempty"`
}
