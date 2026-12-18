// 이 파일: 커널별 수집 현황과 빌드 및 수집 결과 보고를 정의합니다.
package model

import "time"

// Upstream 은 커널 하나의 Ubuntu 최신 상황입니다 (빌드 서버가 알려 줌).
type Upstream struct {
	// LatestTag: 자동 모드는 정식 APT 배포 버전에 대응하는 태그, 직접 지정 모드는 설정한 Git 범위의 최신 태그.
	LatestTag       string    `json:"latest_tag,omitempty"`
	LatestABI       string    `json:"latest_abi,omitempty"` // 네이티브 트랙 전용: LatestTag 릴리스의 커널 ABI 이름 (예: 6.1.0-58-amd64)
	CheckedAt       time.Time `json:"checked_at"`
	AutoDiscoverAt  time.Time `json:"auto_discover_at,omitempty"`  // 네이티브 자동 수집 쿨다운 기준 시각 (최신 태그 확인과 분리)
	UpstreamCheckAt time.Time `json:"upstream_check_at,omitempty"` // 네이티브 최신 태그 확인 요청 쿨다운 시각 (미보고 실패로 CheckedAt이 갱신되지 않게 분리)
	// CollectedTag: CVE 수정을 이 태그까지 수집했음 (이 태그까지의 라이브패치 가능한 수정은 패치로 들어감)
	CollectedTag string `json:"collected_tag,omitempty"`
	// RefreshRequested*: 관리자가 "빌드"를 눌러 바로 수집을 요청함. 빌드 서버가 가져가면 지움
	RefreshRequestedAt time.Time `json:"refresh_requested_at,omitempty"`
	RefreshRequestedBy string    `json:"refresh_requested_by,omitempty"`
	RefreshTakenBy     string    `json:"refresh_taken_by,omitempty"` // 마지막으로 가져간 빌드 서버
	RefreshTakenAt     time.Time `json:"refresh_taken_at,omitempty"`
	// Problem: 빌드 서버가 이 커널을 수집·빌드할 수 없는 이유 (비어 있으면 문제 없음)
	Problem     string    `json:"problem,omitempty"`
	ProblemAt   time.Time `json:"problem_at,omitempty"`
	ProblemKind string    `json:"problem_kind,omitempty"`
	// 명시적인 복구 보고가 확인한 문제의 ProblemAt (범위 밖 전환은 복구가 아님).
	ProblemResolvedRef string        `json:"problem_resolved_ref,omitempty"`
	ProblemResolution  string        `json:"problem_resolution,omitempty"` // admin_exclusion이면 실제 복구가 아님
	ProblemFailure     *TrialFailure `json:"problem_failure,omitempty"`
	// Outside: 빌드 서버의 최근 커널 범위(max_kernels) 밖이라 자동 수집하지 않음 (비어 있으면 범위 안)
	Outside string `json:"outside,omitempty"`
	// Purge*: 관리자가 범위 밖 커널의 빌드 서버 자료(캐시·디버그 심볼·시험 기록) 삭제를 요청함. 빌드 서버가 가져가면 요청을 지움
	PurgeRequestedAt time.Time `json:"purge_requested_at,omitempty"`
	PurgeRequestedBy string    `json:"purge_requested_by,omitempty"`
	PurgeTakenBy     string    `json:"purge_taken_by,omitempty"`
	PurgedAt         time.Time `json:"purged_at,omitempty"`
	PurgeResult      string    `json:"purge_result,omitempty"`
}

// UpstreamReport 는 POST /api/builder/kernels/{kernel}/upstream 본문입니다. 빈 값은 바꾸지 않습니다.
type UpstreamReport struct {
	LatestTag    string `json:"latest_tag"`
	LatestABI    string `json:"latest_abi,omitempty"` // 네이티브 트랙 전용
	CollectedTag string `json:"collected_tag"`
	// Problem: nil 이면 그대로, "" 이면 문제 해결, 그 밖에는 수집·빌드할 수 없는 이유
	Problem        *string       `json:"problem,omitempty"`
	ProblemKind    string        `json:"problem_kind,omitempty"`
	ProblemFailure *TrialFailure `json:"problem_failure,omitempty"`
	// Recovered 는 실제 수집 완료·태그 확인·디스크 여유 회복을 확인한 경우에만 보냅니다.
	Recovered bool `json:"recovered,omitempty"`
	// Outside: nil 이면 그대로, "" 이면 범위 안, 그 밖에는 범위 밖 사유
	Outside *string `json:"outside,omitempty"`
	// Purged: 빌드 서버 자료 삭제 결과 (nil 이면 보고 없음)
	Purged *string `json:"purged,omitempty"`
}

// BuildResult는 할당된 작업의 완료·보류 여부와 빌드 로그 및 산출물을 보고합니다.
type BuildResult struct {
	DistributionProof *DistributionProof `json:"distribution_proof,omitempty"`
	Success           bool               `json:"success"`
	Deferred          bool               `json:"deferred,omitempty"` // temporary archive, lock or disk failure
	Builder           string             `json:"builder,omitempty"`
	JobStartedAt      *time.Time         `json:"job_started_at,omitempty"` // start time from the job assignment
	Error             string             `json:"error,omitempty"`
	Log               string             `json:"log"`
	ModuleName        string             `json:"module_name,omitempty"`
	ModuleBase64      string             `json:"module_base64,omitempty"`
}

// KnownCommitsResponse는 수집 중복을 피할 커밋과 시험에 함께 사용할 활성 패치를 알려 줍니다.
type KnownCommitsResponse struct {
	Commits       []string          `json:"commits"`
	ActivePatches []DiscoveredPatch `json:"active_patches,omitempty"` // 누적 빌드와 같은 순서의 기존 활성 패치
}

// DiscoveredPatch는 수집한 수정 커밋과 관련 CVE 및 패치 본문을 묶습니다.
type DiscoveredPatch struct {
	Debian          *DebianCommit `json:"debian_commit,omitempty"`
	CandidateID     string        `json:"candidate_id,omitempty"`
	ParentCandidate string        `json:"parent_candidate,omitempty"`
	FixedRelease    *FixedRelease `json:"fixed_release,omitempty"`
	Commit          string        `json:"commit"`
	CVEs            []string      `json:"cves"`
	Title           string        `json:"title"`
	Content         string        `json:"content"`
}

// DiscoveredRequest는 한 채널의 수집 결과와 수집한 범위를 등록합니다.
type DiscoveredRequest struct {
	ReviewedBase   *DistributionProof `json:"reviewed_base,omitempty"`
	AutoPin        bool               `json:"auto_pin,omitempty"`
	ExpectedActive []string           `json:"expected_active"`
	Prerelease     bool               `json:"prerelease,omitempty"`
	Patches        []DiscoveredPatch  `json:"patches"`
	Unpatchable    []Unpatchable      `json:"unpatchable"`
	// LatestTag: 이번에 이 태그까지의 CVE 수정을 수집함 (새 빌드 작업이 "어디까지 반영"했는지 기록)
	LatestTag string `json:"latest_tag,omitempty"`
}

// DiscoveredResponse는 새로 등록된 패치 수와 생성된 빌드 작업 번호를 돌려줍니다.
type DiscoveredResponse struct {
	AddedPatches int `json:"added_patches"`
	JobID        int `json:"job_id"` // 0 = 작업을 만들지 않음
}

// 시험 빌드 결과 값 (TrialRecord.Result).
const (
	TrialPassed  = "passed"
	TrialFailed  = "failed"
	TrialSkipped = "skipped"
	TrialReview  = "review"
	TrialSummary = "summary"
)

// CommitTrial records filtering and diagnostic results without creating an active patch.
type CommitTrial struct {
	Fix        string         `json:"fix,omitempty"`
	CVEs       []string       `json:"cves,omitempty"`
	Commits    []string       `json:"commits,omitempty"`
	Channel    string         `json:"channel,omitempty"`
	Stage      string         `json:"stage,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	Comparison bool           `json:"comparison,omitempty"`
	Cached     bool           `json:"cached,omitempty"`
	Conflicts  []string       `json:"conflicts,omitempty"`
	Counts     map[string]int `json:"counts,omitempty"`
}

// TrialRecord 는 빌드 서버가 후보 하나를 시험 빌드한 결과입니다.
// 통과한 후보는 패치가 되지만 실패한 후보는 패치 목록에 남지 않으므로(배포판 네이티브 수집),
// 관리 화면의 빌드 기록에서 시험한 것과 결과를 볼 수 있게 컨트롤러가 커널별로 최근 것만 보관합니다.
type TrialRecord struct {
	CommitTrial
	At          time.Time `json:"at"`                     // 컨트롤러가 받은 시각
	Builder     string    `json:"builder,omitempty"`      // 보고한 빌드 서버 이름
	Title       string    `json:"title"`                  // 예: "6.1.194-1 (arch/x86/events/amd/uncore.c)"
	Release     string    `json:"release,omitempty"`      // 수정이 들어 있는 공식 릴리스 버전
	Paths       []string  `json:"paths,omitempty"`        // 후보가 바꾼 소스 파일
	CandidateID string    `json:"candidate_id,omitempty"` // 배포판 후보 ID (릴리스 리비전/패치 SHA256)
	Result      string    `json:"result"`                 // TrialPassed | TrialFailed
	Error       string    `json:"error,omitempty"`        // 실패 이유 (앞부분만)
	Seconds     float64   `json:"seconds,omitempty"`      // 시험 빌드에 걸린 시간
	JobID       int       `json:"job_id,omitempty"`       // 통과해 만들어진 누적 빌드 작업
}
