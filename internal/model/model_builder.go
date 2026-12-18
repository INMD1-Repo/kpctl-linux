// 이 파일: 빌더의 작업 요청과 응답 및 활동 보고를 정의합니다.
package model

import "time"

// NextJobRequest는 빌더가 처리할 수 있는 커널과 기능을 알려 작업을 배정받습니다.
type NextJobRequest struct {
	DebianCompare      bool   `json:"debian_compare,omitempty"`
	CanCollectReviewed bool   `json:"can_collect_reviewed,omitempty"`
	CanAutoDiscover    bool   `json:"can_auto_discover,omitempty"`
	CanCheckUpstream   bool   `json:"can_check_upstream,omitempty"`
	NativeTrack        string `json:"native_track,omitempty"`
	CanPrerelease      bool   `json:"can_prerelease,omitempty"` // 음수 버전·출시 전 모듈 이름을 처리하는 빌더만 수신
	Builder            string `json:"builder"`
	// Series: 빌드 서버의 Ubuntu 시리즈 (예: noble). 컨트롤러는 이 시리즈의 커널 작업만 줍니다.
	// 비어 있으면 아무 작업이나 줍니다 (시리즈를 정하지 않은 예전 방식).
	Series string `json:"series,omitempty"`
	// Kernels: 설정에 직접 적은 커널. 시리즈와 달라도 이 커널 작업은 받습니다.
	Kernels []string `json:"kernels,omitempty"`
	// Jobs waiting for this builder's APT cooldown. Applies only to this poll.
	DeferredJobIDs []int `json:"deferred_job_ids,omitempty"`
	// CanRefresh: 이 빌드 서버는 BuildTask.Refresh(바로 수집 요청)를 처리할 수 있음. 예전 빌드 서버에는 주지 않음
	CanRefresh bool `json:"can_refresh,omitempty"`
	// CanPurge: 이 빌드 서버는 BuildTask.Purge(범위 밖 커널의 빌드 서버 자료 삭제)를 처리할 수 있음
	CanPurge bool `json:"can_purge,omitempty"`
	// BinarySHA256: 빌드 서버 실행 파일의 sha256 (컨트롤러가 가진 최신 실행 파일과 비교해 웹에 표시)
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// BuilderUpdateRequest / Response: POST /api/builder/update — 빌드 서버 자동 업데이트 확인
type BuilderUpdateRequest struct {
	SHA256 string `json:"sha256"` // 지금 실행 중인 kpctl-builder 의 sha256
}

// BuilderUpdateResponse는 교체할 빌더 바이너리의 크기와 해시를 전달합니다.
type BuilderUpdateResponse struct {
	Update bool   `json:"update"`           // true 면 GET /api/builder/binary 로 받아 교체
	SHA256 string `json:"sha256,omitempty"` // 받을 실행 파일의 sha256 (받은 뒤 확인용)
	Size   int64  `json:"size,omitempty"`
}

// HostKernel 은 등록된 호스트들이 지금 쓰는 커널 하나입니다.
type HostKernel struct {
	Kernel    string `json:"kernel"`              // uname -r
	Signature string `json:"signature,omitempty"` // /proc/version_signature (보고한 호스트가 있으면)
	Hosts     int    `json:"hosts"`               // 이 커널을 쓰는 호스트 수
}

// HostKernelsResponse는 호스트들이 실행하는 커널을 빌더의 수집 후보로 전달합니다.
type HostKernelsResponse struct {
	Kernels []HostKernel `json:"kernels"`
}

// TaskPatch는 누적 빌드에 사용할 패치 본문과 무결성 확인 정보를 담습니다.
type TaskPatch struct {
	ID       string `json:"id"`
	Content  string `json:"content"`
	Filename string `json:"filename,omitempty"`
	Size     int64  `json:"size,omitempty"` // UTF-8 본문의 바이트 수
	SHA256   string `json:"sha256,omitempty"`
}

// BuildKernelInfo는 작업을 넘길 때 호스트 보고에서 확인한 기준 입력입니다.
// 빌드 서버의 로컬 경로나 도구 설정은 전달하지 않습니다.
type BuildKernelInfo struct {
	Kernel         string `json:"kernel"`
	Signature      string `json:"signature"`
	PackageVersion string `json:"package_version"`
	BaseTag        string `json:"base_tag"`
}

// BuildTask는 빌더가 실행할 작업과 순서가 정해진 입력 패치 또는 관리 요청을 전달합니다.
type BuildTask struct {
	ReviewedCandidates []ReviewedCandidate `json:"reviewed_candidates,omitempty"`
	AutoDiscover       bool                `json:"auto_discover,omitempty"`
	CheckUpstream      bool                `json:"check_upstream,omitempty"`
	Job                Job                 `json:"job"`
	Patches            []TaskPatch         `json:"patches"` // 이 순서대로 적용
	KernelInfo         *BuildKernelInfo    `json:"kernel_info,omitempty"`
	// Refresh: 빌드할 작업은 없지만 관리자가 "빌드"를 눌러 바로 수집을 요청한 커널 (Job.ID 는 0)
	Refresh []string `json:"refresh,omitempty"`
	// Purge: 관리자가 웹에서 빌드 서버 자료 삭제를 요청한 범위 밖 커널
	Purge []string `json:"purge,omitempty"`
}

// BuilderInfo 는 빌드 서버가 작업을 확인하러 올 때마다 남기는 기록입니다 (웹에서 요청이 왜 안 넘어가는지 보이게).
type BuilderInfo struct {
	CanPrerelease bool              `json:"can_prerelease,omitempty"`
	Name          string            `json:"name"`
	Series        string            `json:"series,omitempty"`
	Kernels       []string          `json:"kernels,omitempty"`
	CanRefresh    bool              `json:"can_refresh"` // false 면 예전 빌드 서버 (웹의 "빌드" 요청·최신 태그 보고 못 함)
	SHA256        string            `json:"sha256,omitempty"`
	UpToDate      bool              `json:"up_to_date"` // 컨트롤러가 가진 kpctl-builder 와 같은 실행 파일인지
	Addr          string            `json:"addr,omitempty"`
	LastSeen      time.Time         `json:"last_seen"`
	LastPolledAt  time.Time         `json:"last_polled_at,omitempty"`
	HeartbeatAt   time.Time         `json:"heartbeat_at,omitempty"`
	Activity      *BuilderActivity  `json:"activity,omitempty"`
	Resources     *BuilderResources `json:"resources,omitempty"`
	Cache         *BuildCacheStats  `json:"cache,omitempty"`
	Environment   string            `json:"environment,omitempty"`
	LogTruncated  bool              `json:"log_truncated,omitempty"`
	Maintenance   string            `json:"maintenance,omitempty"`
}

// BuilderLogLimit는 실시간 로그 하나의 크기 한도입니다. 완료된 작업 로그는 별도로 저장합니다.
const BuilderLogLimit = 256 << 10

// BuilderActivity는 빌더의 현재 작업 단계와 시험 빌드 진행률을 나타냅니다.
type BuilderActivity struct {
	Phase        string    `json:"phase"`
	Step         string    `json:"step,omitempty"`
	Kernel       string    `json:"kernel,omitempty"`
	JobID        int       `json:"job_id,omitempty"`
	Version      int       `json:"version,omitempty"`
	JobStartedAt time.Time `json:"job_started_at,omitempty"`
	Commit       string    `json:"commit,omitempty"`
	CVEs         []string  `json:"cves,omitempty"`
	Current      int       `json:"current,omitempty"`
	Total        int       `json:"total,omitempty"`
	Message      string    `json:"message,omitempty"`
	StartedAt    time.Time `json:"started_at"`
}

// BuilderResources는 빌더의 CPU·메모리·디스크 사용 현황과 빌드 한도를 담습니다.
type BuilderResources struct {
	CPUs            int     `json:"cpus"`
	Jobs            int     `json:"jobs"`
	Load1           float64 `json:"load1"`
	MemoryTotal     uint64  `json:"memory_total"`
	MemoryAvailable uint64  `json:"memory_available"`
	DiskTotal       uint64  `json:"disk_total"`
	DiskAvailable   uint64  `json:"disk_available"`
	DiskMinimum     uint64  `json:"disk_minimum,omitempty"`
}

// BuilderHeartbeatRequest는 작업 실행 중에도 활동과 자원 상태 및 로그를 컨트롤러에 보고합니다.
type BuilderHeartbeatRequest struct {
	Maintenance string `json:"maintenance,omitempty"`
	NextJobRequest
	Activity     BuilderActivity  `json:"activity"`
	Resources    BuilderResources `json:"resources"`
	Cache        *BuildCacheStats `json:"cache,omitempty"`
	Environment  string           `json:"environment"`
	Log          string           `json:"log"`
	JobLog       string           `json:"job_log,omitempty"`
	LogTruncated bool             `json:"log_truncated,omitempty"`
}

// BuildCacheStats는 캐시 적중과 빌드 단계별 소요 시간을 기록합니다.
type BuildCacheStats struct {
	Enabled             bool     `json:"enabled"`
	Kernel              string   `json:"kernel"`
	Key                 string   `json:"key,omitempty"`
	Hits                int64    `json:"hits"`
	Misses              int64    `json:"misses"`
	HitRate             *float64 `json:"hit_rate"`
	BuildSeconds        float64  `json:"build_seconds"`
	BaselineSeconds     float64  `json:"baseline_seconds,omitempty"`
	VerificationSeconds float64  `json:"verification_seconds,omitempty"`
	Warning             string   `json:"warning,omitempty"`
}

// BuilderDetail은 조회 시점의 빌더 상태와 실시간 로그를 함께 전달합니다.
type BuilderDetail struct {
	Now     time.Time    `json:"now,omitempty"`
	Builder *BuilderInfo `json:"builder"`
	Log     string       `json:"log"`
}
