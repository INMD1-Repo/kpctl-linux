// 이 파일: 호스트별 CVE 현황을 조회하고 상태·검색어·페이지에 맞게 결과를 응답합니다.
package controller

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/model"
)

// CVE 현황 표 한 페이지의 행 수는 limit 으로 10~40건(10건 단위)을 고릅니다.
// 웹 화면(CoverageResults.jsx)의 PAGE_SIZES 와 맞춥니다.
const (
	coveragePageStep    = 10
	coverageMaxPageSize = 40
)

type coverageRow struct {
	CVE               string   `json:"cve"`
	Priority          string   `json:"priority"`
	BaseStatus        string   `json:"base_status"`
	Status            string   `json:"status"`
	Fixed             string   `json:"fixed,omitempty"`
	VendorFixVersions []string `json:"vendor_fix_versions,omitempty"`
	PatchIDs          []string `json:"patch_ids,omitempty"`
	IncludedPatchIDs  []string `json:"included_patch_ids,omitempty"`
	Details           []string `json:"details,omitempty"`
	TrackerURL        string   `json:"tracker_url,omitempty"`
	TrackerStatus     string   `json:"tracker_status,omitempty"`
	Urgency           string   `json:"urgency,omitempty"`
	NoDSA             string   `json:"nodsa,omitempty"`
	NoDSAReason       string   `json:"nodsa_reason,omitempty"`
	CandidateVersion  string   `json:"candidate_release_version,omitempty"`
}

func (s *Server) validationStatus() *model.ValidationStatus {
	path := filepath.Join(s.cfg.DataDir, "validation-state.json")
	info, err := os.Stat(path)
	if err != nil || info.Size() > 1<<20 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var v model.ValidationStatus
	if json.Unmarshal(data, &v) != nil {
		return nil
	}
	return &v
}

// 커널 기본 패키지와 현재 적용된 패치의 CVE 근거를 같은 응답에서 확인할 수 있게 합니다.
func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request, who string) {
	snapshot := s.coverageSnapshot(r.URL.Query().Get("host"))
	host := snapshot.host
	if host == nil {
		writeErr(w, fail(http.StatusNotFound, "호스트를 찾을 수 없습니다"))
		return
	}
	if host.Status.Distribution != nil {
		if host.Status.Distribution.Distro == "debian" {
			s.handleDebianCoverage(w, r, snapshot)
			return
		}
		writeErr(w, fail(http.StatusBadRequest, "이 배포판의 전체 CVE 인벤토리는 제공하지 않습니다. 공식 릴리스에서 수집한 수정은 kpctl patches -kernel %s 에서 확인하세요", host.Status.TrackKey()))
		return
	}
	lts := model.LTSForKernel(host.Status.Kernel)
	base := model.SignatureVersion(host.Status.KernelSignature)
	if lts == nil || model.IsHWESignature(host.Status.KernelSignature) || !debVersion.MatchString(base) || !strings.HasPrefix(base, model.KernelABI(host.Status.Kernel)+".") {
		writeErr(w, fail(http.StatusBadRequest, "정확한 Ubuntu GA 커널 서명이 필요합니다"))
		return
	}
	s.coverageMu.Lock()
	cache, findings, err := s.coverageBase(lts.Codename, base)
	if err != nil {
		s.coverageMu.Unlock()
		writeErr(w, fail(http.StatusServiceUnavailable, "공식 CVE 목록을 읽을 수 없습니다: %v", err))
		return
	}
	feed := cache.feed // immutable after unlock
	s.coverageMu.Unlock()
	rows, counts := snapshot.rows(feed, findings, lts.Codename)
	filtered, offset, end := coveragePage(rows, r)
	writeJSON(w, http.StatusOK, map[string]any{"host_id": host.ID, "kernel": host.Status.Kernel, "base_version": base, "series": lts.Codename,
		"source_url": feed.Source, "source_sha256": feed.SHA256, "license": feed.License, "fetched_at": feed.FetchedAt, "source_stale": coverageStale(feed.FetchedAt),
		"inventory_count": len(feed.Records), "counts": counts, "total": len(filtered), "offset": offset, "rows": filtered[offset:end], "validation": s.validationStatus()})
}

func coverageStale(fetched time.Time) bool {
	age := time.Since(fetched)
	return age > 72*time.Hour || age < -5*time.Minute
}

// 심각도와 CVE 번호로 정렬한 뒤 검색 조건과 페이지 범위를 적용합니다.
func coveragePage(rows []coverageRow, r *http.Request) ([]coverageRow, int, int) {
	priority := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4, "unknown": 5}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Priority != rows[j].Priority {
			return priority[rows[i].Priority] < priority[rows[j].Priority]
		}
		return rows[i].CVE > rows[j].CVE
	})
	filter := newCoverageFilter(r)
	filtered := []coverageRow{}
	for _, row := range rows {
		actionable := row.Status != "base_fixed" && row.Status != "outside_range" && row.Status != "unknown"
		if filter.matches(row.CVE, row.Status, actionable) {
			filtered = append(filtered, row)
		}
	}
	offset := min(filter.offset, len(filtered))
	end := min(offset+filter.limit, len(filtered))
	return filtered, offset, end
}

type coverageFilter struct {
	state, query  string
	offset, limit int
}

func newCoverageFilter(r *http.Request) coverageFilter {
	values := r.URL.Query()
	state := values.Get("state")
	if state == "" {
		state = "actionable"
	}
	offset, _ := strconv.Atoi(values.Get("offset"))
	return coverageFilter{state: state, query: strings.ToUpper(strings.TrimSpace(values.Get("q"))), offset: max(0, offset),
		limit: coveragePageLimit(values.Get("limit"))}
}

// coveragePageLimit 은 10·20·30·40 만 받고, 없거나 잘못된 값은 10건으로 봅니다.
func coveragePageLimit(raw string) int {
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < coveragePageStep || limit > coverageMaxPageSize || limit%coveragePageStep != 0 {
		return coveragePageStep
	}
	return limit
}

func (f coverageFilter) matches(cve, status string, actionable bool) bool {
	return (f.state == "all" || f.state == status || f.state == "actionable" && actionable) && strings.Contains(cve, f.query)
}
