// 이 파일: Debian 트래커 판정을 호스트의 공식 패키지 버전과 대조해 CVE 현황을 응답합니다.
package controller

import (
	"net/http"

	"kpctl/internal/model"
)

func (s *Server) handleDebianCoverage(w http.ResponseWriter, r *http.Request, snapshot hostCoverage) {
	host := snapshot.host
	k, ok := model.DistributionTrack(host.Status.TrackKey())
	series := debianCoverageSeries[k.Release]
	if !ok || series == "" {
		writeErr(w, fail(http.StatusBadRequest, "정확한 Debian 기본 커널 트랙과 패키지 버전이 필요합니다"))
		return
	}
	feed, refreshErr := s.debianCoverage.inventory(r.Context(), s.cfg.DataDir)
	if feed == nil {
		writeErr(w, fail(http.StatusServiceUnavailable, "Debian 공식 CVE 목록을 읽을 수 없습니다: %v", refreshErr))
		return
	}
	fixed, err := feed.fixedAtVersion(series, k.Version)
	if err != nil {
		writeErr(w, fail(http.StatusServiceUnavailable, "Debian 패키지 버전을 비교할 수 없습니다: %v", err))
		return
	}
	filter := newCoverageFilter(r)
	rows := make([]coverageRow, 0, coveragePageSize)
	counts := map[string]int{"base_fixed": 0, "not_affected": 0, "update_available": 0, "open": 0, "undetermined": 0}
	total := 0
	candidates := snapshot.debianCandidateVersions(k)
	for _, record := range feed.Series[series] {
		status := record.hostStatus(fixed)
		counts[status]++
		actionable := status != "base_fixed" && status != "not_affected" && record.Urgency != "unimportant"
		if !filter.matches(record.CVE, status, actionable) {
			continue
		}
		if total >= filter.offset && len(rows) < coveragePageSize {
			candidate := candidates[record.CVE]
			if candidate == "" {
				candidate = candidates[""] // legacy per-file hint
			}
			rows = append(rows, record.row(status, candidate))
		}
		total++
	}
	result := map[string]any{"host_id": host.ID, "kernel": host.Status.Kernel, "series": series, "base_version": k.Version,
		"source_provider": "debian", "source_url": feed.Source, "source_sha256": feed.SHA256, "license": "",
		"fetched_at": feed.FetchedAt, "source_stale": coverageStale(feed.FetchedAt),
		"inventory_count": len(feed.Series[series]), "counts": counts, "total": total, "offset": min(filter.offset, total), "rows": rows,
		"validation": s.validationStatus()}
	if refreshErr != nil {
		result["source_refresh_error"] = refreshErr.Error()
	}
	writeJSON(w, http.StatusOK, result)
}

// 수만 건의 CVE가 같은 수정 버전을 공유합니다. dpkg는 서로 다른 버전 쌍에 한 번만 실행합니다.
func (feed *debianInventory) fixedAtVersion(series, version string) (map[string]bool, error) {
	feed.mu.Lock()
	defer feed.mu.Unlock()
	key := series + "/" + version
	if results := feed.bases[key]; results != nil {
		return results, nil
	}
	results := make(map[string]bool)
	for _, r := range feed.Series[series] {
		if r.Status != "resolved" || r.Fixed == "0" || !debVersion.MatchString(r.Fixed) {
			continue
		}
		if _, found := results[r.Fixed]; found {
			continue
		}
		order, err := debCompare(r.Fixed, version)
		if err != nil {
			return nil, err
		}
		results[r.Fixed] = order <= 0
	}
	feed.bases[key] = results
	return results, nil
}

func (r debianRecord) hostStatus(fixed map[string]bool) string {
	switch r.Status {
	case "open":
		return "open"
	case "resolved":
		if r.Fixed == "0" {
			return "not_affected"
		}
		if installed, known := fixed[r.Fixed]; known {
			if installed {
				return "base_fixed"
			}
			return "update_available"
		}
	}
	return "undetermined"
}

func (r debianRecord) row(status, candidate string) coverageRow {
	row := coverageRow{CVE: r.CVE, Status: status, BaseStatus: status, Priority: "unknown",
		TrackerURL: debianTracker + r.CVE, TrackerStatus: r.Status, Urgency: r.Urgency, NoDSA: r.NoDSA, NoDSAReason: r.NoDSAReason}
	if status == "base_fixed" || status == "update_available" {
		row.Fixed = r.Fixed
		row.VendorFixVersions = []string{r.Fixed}
	}
	if status == "update_available" && candidate != "" {
		if order, err := debCompare(r.Fixed, candidate); err == nil && order <= 0 {
			row.CandidateVersion = candidate
		}
	}
	return row
}

// 커밋 후보는 명시적으로 연결한 CVE에만 표시합니다. 기존 파일 후보의
// 릴리스 전체에 대한 참고 표시는 별도로 보관합니다.
func (snapshot hostCoverage) debianCandidateVersions(k model.DistributionKernel) map[string]string {
	latest := map[string]string{}
	for _, p := range snapshot.patches {
		if p.Source != "debian" || p.State != model.PatchActive || p.Prerelease || !p.FixedRelease.ValidFor(k, p.Commit) {
			continue
		}
		version := p.FixedRelease.Version
		ids := p.CVEs
		if p.Debian == nil {
			ids = []string{""}
		}
		for _, id := range ids {
			if prev := latest[id]; prev == "" {
				latest[id] = version
			} else if prev != version {
				if order, err := debCompare(version, prev); err == nil && order > 0 {
					latest[id] = version
				}
			}
		}
	}
	return latest
}
