// 이 파일: 호스트의 실제 적용 기록과 공식·로컬 CVE를 대조하여 상태별 행과 건수를 계산합니다.
package controller

import (
	"time"

	"kpctl/internal/model"
)

type hostCoverage struct {
	host                    *model.Host
	patches                 []model.Patch
	unpatchable             map[string][]string
	adminExcluded, included map[string]bool
}

// 잠금 밖에서 CVE를 집계할 수 있게 적용 증거와 커널별 패치 기록을 복사합니다.
func (s *Server) coverageSnapshot(hostID string) hostCoverage {
	snapshot := hostCoverage{patches: []model.Patch{}, unpatchable: map[string][]string{}, adminExcluded: map[string]bool{}, included: map[string]bool{}}
	s.store.View(func(st *State) {
		h := st.Hosts[hostID]
		if h == nil {
			return
		}
		cp := *h
		cp.TokenHash = ""
		snapshot.host = &cp
		if j := st.releasedJob(h.Status.TrackKey(), h.Status.Version); j != nil && len(h.Status.Loaded) == 1 {
			lp := h.Status.Loaded[0]
			age := time.Since(h.LastSeen)
			if lp.Name == j.ModuleName && lp.Enabled && !lp.Transition && h.Status.Error == "" && age >= -30*time.Second && age <= time.Duration(s.settings().HostStaleMinutes)*time.Minute {
				for _, id := range j.PatchIDs {
					snapshot.included[id] = true
				}
			}
		}
		for _, p := range st.Patches {
			if p.Kernel == h.Status.TrackKey() {
				cp := *p
				snapshot.patches = append(snapshot.patches, cp)
			}
		}
		for _, u := range st.Unpatchable {
			if u.Kernel == h.Status.TrackKey() {
				for _, cve := range u.CVEs {
					detail := u.Title + ": " + u.Reason
					if u.Decision != nil {
						snapshot.adminExcluded[cve] = true
						detail = "미해결 · 관리자 제외: " + detail
					}
					snapshot.unpatchable[cve] = append(snapshot.unpatchable[cve], detail)
				}
			}
		}
	})
	return snapshot
}

// 공식 목록에 없는 로컬 패치나 제외 판정도 표와 집계에 포함합니다.
func (snapshot hostCoverage) rows(feed vendorInventory, findings map[string]baseFinding, series string) ([]coverageRow, map[string]int) {
	byCVE := map[string][]model.Patch{}
	for _, p := range snapshot.patches {
		for _, id := range p.CVEs {
			byCVE[id] = append(byCVE[id], p)
		}
	}
	counts := map[string]int{}
	rows := []coverageRow{}
	seen := map[string]bool{}
	for _, record := range feed.Records {
		seen[record.ID] = true
		row := snapshot.vendorRow(record, findings[record.ID], series, byCVE[record.ID])
		counts[row.Status]++
		rows = append(rows, row)
	}
	// 공식 목록에 없는 로컬 CVE도 남깁니다.
	for id, ps := range byCVE {
		if seen[id] {
			continue
		}
		row := coverageRow{CVE: id, Priority: "unknown", BaseStatus: "unknown", Status: "unknown"}
		missing := len(snapshot.unpatchable[id]) > 0
		row.Details = append(row.Details, snapshot.unpatchable[id]...)
		for _, p := range ps {
			row.PatchIDs = append(row.PatchIDs, p.ID)
			row.Details = append(row.Details, p.Title)
			if snapshot.included[p.ID] {
				row.IncludedPatchIDs = append(row.IncludedPatchIDs, p.ID)
			} else {
				missing = true
			}
		}
		if len(row.IncludedPatchIDs) > 0 {
			row.Status = "included"
			if missing {
				row.Status = "partial"
			}
		}
		if snapshot.adminExcluded[row.CVE] {
			row.Status = "admin_excluded"
		}
		counts[row.Status]++
		rows = append(rows, row)
	}
	for id, details := range snapshot.unpatchable {
		if !seen[id] && len(byCVE[id]) == 0 {
			status := "unpatchable"
			if snapshot.adminExcluded[id] {
				status = "admin_excluded"
			}
			rows = append(rows, coverageRow{CVE: id, Priority: "unknown", BaseStatus: "unknown", Status: status, Details: details})
			counts[status]++
		}
	}
	return rows, counts
}

// 배포판의 영향 범위에 실제 적용·누락과 관리자 제외 근거를 우선순위대로 반영합니다.
func (snapshot hostCoverage) vendorRow(record vendorCVE, finding baseFinding, series string, patches []model.Patch) coverageRow {
	row := coverageRow{CVE: record.ID, Priority: record.Priority, BaseStatus: finding.Status, Status: finding.Status, Fixed: finding.Fixed}
	for _, interval := range record.Releases[series].Ranges {
		for _, event := range interval.Events {
			if fixed := event["fixed"]; debVersion.MatchString(fixed) {
				row.VendorFixVersions = append(row.VendorFixVersions, fixed)
			}
		}
	}
	if finding.Status == "affected" {
		row.Status = "not_collected"
		if len(row.VendorFixVersions) == 0 {
			row.Status = "vendor_fix_unknown"
		}
		if len(snapshot.unpatchable[record.ID]) > 0 {
			row.Status = "unpatchable"
		}
		for _, p := range patches {
			if p.State == model.PatchActive {
				row.Status = "pending"
			} else if row.Status == "not_collected" || row.Status == "vendor_fix_unknown" {
				row.Status = "disabled"
			}
		}
	}
	missing := len(snapshot.unpatchable[record.ID]) > 0
	row.Details = append(row.Details, snapshot.unpatchable[record.ID]...)
	for _, p := range patches {
		row.PatchIDs = append(row.PatchIDs, p.ID)
		row.Details = append(row.Details, p.Title+" ["+p.State+"] "+p.Reason)
		if snapshot.included[p.ID] {
			row.IncludedPatchIDs = append(row.IncludedPatchIDs, p.ID)
		} else {
			missing = true
		}
	}
	if len(row.IncludedPatchIDs) > 0 {
		row.Status = "included"
		if missing {
			row.Status = "partial"
		}
	}
	if snapshot.adminExcluded[row.CVE] {
		row.Status = "admin_excluded"
	}
	return row
}
