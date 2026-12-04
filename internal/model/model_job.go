// 이 파일: 누적 패치 빌드 작업의 상태와 링별 배포 목표를 정의합니다.
package model

import "time"

// 빌드 작업 상태 흐름:
//
//	queued → running → built → released
//	                ↘ failed
//	(새 작업이 생기면 이전의 queued/running/built 작업은 superseded)
const (
	JobQueued     = "queued"     // 빌드 서버가 가져가기를 기다림
	JobRunning    = "running"    // 빌드 서버가 빌드 중
	JobBuilt      = "built"      // 빌드 성공, 관리자 승인 대기
	JobFailed     = "failed"     // 빌드 실패
	JobReleased   = "released"   // 승인되어 배포됨
	JobSuperseded = "superseded" // 더 새로운 작업에 포함되어 폐기됨
)

// Job 은 "커널 하나에 대한 누적 패치 한 버전"을 만드는 작업입니다.
type Job struct {
	CandidateProofVerified bool               `json:"candidate_proof_verified,omitempty"`
	DistributionProof      *DistributionProof `json:"distribution_proof,omitempty"`
	Prerelease             bool               `json:"prerelease,omitempty"`
	PrereleaseVersion      int                `json:"prerelease_version,omitempty"` // 출시 전 전용 양수 번호; Version은 충돌 없는 음수 전송 식별자
	ID                     int                `json:"id"`
	Kernel                 string             `json:"kernel"`
	Version                int                `json:"version"`       // 정식은 커널별 양수 순번, 출시 전은 별도 음수 식별자
	PatchIDs               []string           `json:"patch_ids"`     // 이 버전에 포함된 모든 패치
	NewPatchIDs            []string           `json:"new_patch_ids"` // 직전 배포 버전에 없던 패치
	Urgent                 bool               `json:"urgent"`
	Status                 string             `json:"status"`
	Builder                string             `json:"builder,omitempty"`
	Error                  string             `json:"error,omitempty"`
	ModuleName             string             `json:"module_name,omitempty"`     // 커널 모듈 이름 (= .ko 파일 이름)
	SHA256                 string             `json:"sha256,omitempty"`          // 배포되는 .ko 파일의 해시
	UnsignedSHA256         string             `json:"unsigned_sha256,omitempty"` // 업로드된 서명 전 원본 바이트 고정
	RequestedBy            string             `json:"requested_by"`
	ApprovedBy             string             `json:"approved_by,omitempty"`
	CreatedAt              time.Time          `json:"created_at"`
	StartedAt              time.Time          `json:"started_at"`
	HeartbeatAt            time.Time          `json:"heartbeat_at,omitempty"` // 실행 중인 빌더의 마지막 상태 보고
	FinishedAt             time.Time          `json:"finished_at"`
	ReleasedAt             time.Time          `json:"released_at"`
	// UpToTag: 이 버전이 반영한 Ubuntu 태그. 예: "Ubuntu-7.0.0-42.42" → 호스트 커널이 28 이어도 42 까지의 수정이 들어 있음
	UpToTag          string                     `json:"up_to_tag,omitempty"`
	VMTest           *VMTestResult              `json:"vm_test,omitempty"`
	SigningArtifacts map[string]SigningArtifact `json:"signing_artifacts,omitempty"`
	ActiveSigningKey string                     `json:"active_signing_key,omitempty"`
}

// Track 은 커널 버전 하나의 배포 상태입니다.
// RingVersions[링 번호] = 그 링에 배포할 패치 버전 (0 = 패치 없음)
type Track struct {
	NextPrereleaseVersion  int               `json:"next_prerelease_version,omitempty"`
	PrereleaseRingVersions map[int]int       `json:"prerelease_ring_versions,omitempty"`
	PrereleaseRingSetAt    map[int]time.Time `json:"prerelease_ring_set_at,omitempty"`
	Kernel                 string            `json:"kernel"`
	NextVersion            int               `json:"next_version"`
	RingVersions           map[int]int       `json:"ring_versions"`
	RingSetAt              map[int]time.Time `json:"ring_set_at"`
	// AutoHold: 비어 있지 않으면 이 커널은 자동 배포를 멈춥니다 (롤백, 호스트 오류 등). 값은 이유입니다.
	AutoHold string `json:"auto_hold,omitempty"`
	// 종류가 없는 예전 멈춤은 수동 멈춤으로 취급합니다. 문구를 해석하지 않습니다.
	AutoHoldKind string    `json:"auto_hold_kind,omitempty"`
	AutoHoldRef  string    `json:"auto_hold_ref,omitempty"`
	AutoHoldAt   time.Time `json:"auto_hold_at,omitempty"`
	// AutoHoldResolved: 자동으로 건 멈춤의 원인이 사라졌으면 그 내용 (멈춤은 사람이 자동 재개로 풉니다).
	AutoHoldResolved string `json:"auto_hold_resolved,omitempty"`
}
