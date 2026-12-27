// 이 파일: 관리자의 패치 배포 요청과 전체 상태 응답을 정의합니다.
package model

import "time"

// SubmitPatchRequest는 관리자가 직접 제출한 패치 본문과 긴급 여부를 전달합니다.
type SubmitPatchRequest struct {
	Title   string   `json:"title"`
	CVEs    []string `json:"cves"`
	Content string   `json:"content"`
	Urgent  bool     `json:"urgent"`
}

// SubmitPatchResponse는 제출한 패치와 그 패치를 포함하는 빌드 작업을 식별합니다.
type SubmitPatchResponse struct {
	PatchID string `json:"patch_id"`
	JobID   int    `json:"job_id"`
	Version int    `json:"version"`
}

// BuildRequest는 누적 빌드를 요청할 채널과 긴급 여부를 지정합니다.
type BuildRequest struct {
	Urgent     bool `json:"urgent"`
	Prerelease bool `json:"prerelease,omitempty"`
}

// ApproveRequest는 승인할 작업이 출시 전 채널에 속하는지 지정합니다.
type ApproveRequest struct {
	Prerelease bool `json:"prerelease,omitempty"`
}

// PromoteRequest는 배포할 링과 채널 및 예상 버전을 지정합니다.
type PromoteRequest struct {
	Ring            int  `json:"ring"`
	Force           bool `json:"force"`
	Prerelease      bool `json:"prerelease,omitempty"`
	ExpectedVersion *int `json:"expected_version,omitempty"`
}

// RollbackRequest는 선택한 채널에서 되돌아갈 버전을 지정합니다.
type RollbackRequest struct {
	Version    int  `json:"version"`
	Prerelease bool `json:"prerelease,omitempty"`
}

// PatchStateRequest는 패치의 다음 활성 상태를 지정합니다.
type PatchStateRequest struct {
	State string `json:"state"`
}

// HostUpdateRequest는 관리자가 선택한 호스트 설정만 갱신합니다.
type HostUpdateRequest struct {
	DeviceRoles  map[string]string `json:"device_roles,omitempty"` // 생략하면 유지하고 빈 객체면 모두 지움
	Ring         *int              `json:"ring,omitempty"`
	RebootPolicy *string           `json:"reboot_policy,omitempty"`
	ConsoleURL   *string           `json:"console_url,omitempty"`
}

// CordonRequest는 호스트의 배포 차단 여부를 지정합니다.
type CordonRequest struct {
	On bool `json:"on"`
}

// AutoPauseRequest는 전체 자동 배포를 일시 중지하거나 재개하도록 요청합니다.
type AutoPauseRequest struct {
	Paused bool `json:"paused"`
}

// AutoHoldRequest는 커널별 자동 배포 보류 여부를 지정합니다.
type AutoHoldRequest struct {
	Hold bool `json:"hold"`
}

// AutoStatus 는 자동 배포(auto_rollout) 현황입니다.
type AutoStatus struct {
	Enabled     bool   `json:"enabled"`      // 설정에서 켰는지
	ApproveOnly bool   `json:"approve_only"` // 첫 번째 링까지만 자동
	SoakMinutes int    `json:"soak_minutes"` // 다음 링으로 넘어가기 전 최소 관찰 시간
	Paused      bool   `json:"paused"`       // 전체 일시 중지
	PausedBy    string `json:"paused_by,omitempty"`
	// Notes[커널] = 그 커널이 지금 자동으로 진행되지 않는 이유
	Notes map[string][]string `json:"notes,omitempty"`
}

// StatusResponse는 관리 화면과 CLI가 함께 사용하는 호스트·작업·배포 현황입니다.
type StatusResponse struct {
	NativeAutoPin    bool           `json:"native_auto_pin,omitempty"`
	Now              time.Time      `json:"now"`
	Who              string         `json:"who,omitempty"` // 이 요청을 보낸 관리자
	Rings            []int          `json:"rings"`
	HostStaleMinutes int            `json:"host_stale_minutes"`
	Auto             *AutoStatus    `json:"auto,omitempty"`
	Tracks           []*Track       `json:"tracks"`
	Jobs             []*Job         `json:"jobs"`
	Hosts            []*Host        `json:"hosts"`
	Unpatchable      []*Unpatchable `json:"unpatchable"`
	// LatestReleased[커널] = 배포(승인)된 가장 높은 버전 (호스트 "즉시 업데이트" 버튼용)
	LatestReleased map[string]int `json:"latest_released"`
	// Upstream[커널] = Ubuntu 최신 태그, 수집 상황 (호스트 "업데이트/빌드" 버튼용)
	Upstream map[string]*Upstream `json:"upstream"`
	// Builders[이름] = 최근에 작업을 확인하러 온 빌드 서버
	Builders map[string]*BuilderInfo `json:"builders"`
	// ReleasedTags[커널][버전] = 그 배포 버전이 반영한 Ubuntu 태그 ("어디까지 올라갔나" 표시용)
	ReleasedTags map[string]map[int]string `json:"released_tags"`
	Validation   *ValidationStatus         `json:"validation,omitempty"`
}

// ValidationStatus는 명시적으로 설정한 시험 환경에서의 진행 상태와 검증 기록입니다.
type ValidationStatus struct {
	Phase         string             `json:"phase"`
	StartedAt     time.Time          `json:"started_at"`
	EligibleAfter time.Time          `json:"eligible_after"`
	UpdatedAt     time.Time          `json:"updated_at"`
	CompletedAt   *time.Time         `json:"completed_at,omitempty"`
	Error         string             `json:"error,omitempty"`
	LastAction    *ValidationAction  `json:"last_action,omitempty"`
	Targets       []ValidationTarget `json:"targets,omitempty"`
}

// ValidationAction은 검증 과정에서 마지막으로 수행한 작업의 경로와 상태입니다.
type ValidationAction struct {
	Path  string `json:"path"`
	State string `json:"state"`
}

// ValidationTarget은 검증 대상 커널의 링별 버전을 기록합니다.
type ValidationTarget struct {
	Kernel       string      `json:"kernel"`
	RingVersions map[int]int `json:"ring_versions"`
}
