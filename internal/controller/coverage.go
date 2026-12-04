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

// coveragePageSize 는 CVE 현황 표 한 페이지의 행 수입니다. 웹 화면(Coverage.jsx)의 PAGE_SIZE 와 맞춥니다.
const coveragePageSize = 15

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
	age := time.Since(feed.FetchedAt)
	writeJSON(w, http.StatusOK, map[string]any{"host_id": host.ID, "kernel": host.Status.Kernel, "base_version": base, "series": lts.Codename,
		"source_url": feed.Source, "source_sha256": feed.SHA256, "license": feed.License, "fetched_at": feed.FetchedAt, "source_stale": age > 72*time.Hour || age < -5*time.Minute,
		"inventory_count": len(feed.Records), "counts": counts, "total": len(filtered), "offset": offset, "rows": filtered[offset:end], "validation": s.validationStatus()})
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
	filter := r.URL.Query().Get("state")
	if filter == "" {
		filter = "actionable"
	}
	query := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("q")))
	filtered := []coverageRow{}
	for _, row := range rows {
		if filter == "actionable" && (row.Status == "base_fixed" || row.Status == "outside_range" || row.Status == "unknown") {
			continue
		}
		if filter != "all" && filter != "actionable" && filter != row.Status {
			continue
		}
		if query != "" && !strings.Contains(row.CVE, query) {
			continue
		}
		filtered = append(filtered, row)
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + coveragePageSize
	if end > len(filtered) {
		end = len(filtered)
	}
	return filtered, offset, end
}
