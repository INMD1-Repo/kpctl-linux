// 이 파일: 패치와 시험 실패에 관한 결정 및 입력 기록을 정의합니다.
package model

import "time"

// 패치 상태
const (
	PatchActive   = "active"   // 누적 패치에 포함됨
	PatchRejected = "rejected" // 예전 버전에서 자동 제외된 기록 (kpctl patch enable 로 되살릴 수 있음)
	PatchDisabled = "disabled" // 관리자가 직접 제외함
)

// Patch 는 누적 패치를 구성하는 패치 하나입니다.
// 패치 본문(diff)은 컨트롤러 data_dir/patches/<ID>.patch 파일에 따로 저장됩니다.
type Patch struct {
	Debian          *DebianCommit `json:"debian_commit,omitempty"`
	Paths           []string      `json:"paths,omitempty"`
	ParentCandidate string        `json:"parent_candidate,omitempty"`
	CandidateID     string        `json:"candidate_id,omitempty"` // Package commit and hash of the reviewed diff.
	FixedRelease    *FixedRelease `json:"fixed_release,omitempty"`
	Prerelease      bool          `json:"prerelease,omitempty"` // 정식 수집·누적본과 분리한 출시 전 입력
	ID              string        `json:"id"`                   // 예: p0007
	Kernel          string        `json:"kernel"`               // 예: 6.8.0-85-generic
	Source          string        `json:"source"`               // "ubuntu" (자동 수집) 또는 "manual" (kpctl submit)
	Commit          string        `json:"commit,omitempty"`     // Ubuntu 커널 git 커밋 해시 (manual 이면 비어 있음)
	CVEs            []string      `json:"cves"`
	Title           string        `json:"title"`
	State           string        `json:"state"`
	Reason          string        `json:"reason,omitempty"` // rejected/disabled 이유
	AddedBy         string        `json:"added_by"`
	AddedAt         time.Time     `json:"added_at"`
}

// Unpatchable은 기존 불가 판정 이력과 미해결 커밋의 관리자 제외를 보관합니다.
// 새 시험 실패는 자동으로 추가하지 않습니다. Decision이 있는 항목은 불가 판정이 아닙니다.
type Unpatchable struct {
	Kernel  string    `json:"kernel"`
	Commit  string    `json:"commit"`
	CVEs    []string  `json:"cves"`
	Title   string    `json:"title"`
	Reason  string    `json:"reason"`
	FoundAt time.Time `json:"found_at"`
	// Decision가 있으면 불가 판정이 아니라, 미해결로 남기는 관리자 제외입니다.
	Decision *CommitDecision `json:"decision,omitempty"`
}

const (
	FailureBusy        = "busy"
	FailureEnvironment = "environment"
	FailureUnsupported = "unsupported"
	FailureArtifact    = "artifact"
	FailureUnknown     = "unknown"
)

// BuildInput은 결정 당시의 입력 기록입니다. 입력 변경 시 자동 무효화하지 않습니다.
type BuildInput struct {
	BaseTag   string `json:"base_tag"`
	BuildTool string `json:"build_tool"`
	Profile   string `json:"profile,omitempty"`
	Image     string `json:"image,omitempty"`
}

// TrialFailure는 시험 실패를 검토할 때 필요한 커밋과 빌드 입력을 보존합니다.
type TrialFailure struct {
	Commit string     `json:"commit"`
	CVEs   []string   `json:"cves"`
	Title  string     `json:"title"`
	Input  BuildInput `json:"input"`
}

// CommitDecision은 커밋 처리 결정을 내린 사람과 시각 및 당시의 입력을 기록합니다.
type CommitDecision struct {
	By    string     `json:"by"`
	At    time.Time  `json:"at"`
	Input BuildInput `json:"input"`
}

// ExcludeCommitRequest는 검토 중인 커밋을 제외할 사유와 관련 문제의 참조를 전달합니다.
type ExcludeCommitRequest struct {
	Reason     string `json:"reason"`
	ProblemRef string `json:"problem_ref"`
}
