// 이 파일: CVE 없이 등록된 Debian 파일 단위 패치에 트래커 기준 릴리스 CVE를 참고로 붙입니다.
package controller

import (
	"context"
	"slices"
	"time"

	"kpctl/internal/model"
)

// 패치 목록 응답이 트래커 목록을 처음 받는 동안 오래 멈추지 않게 합니다.
const releaseCVEWait = 2 * time.Second

// listedPatch 는 패치 목록의 한 행입니다. ReleaseCVEs 는 패치가 증명한 CVE가 아니라,
// Debian 트래커가 기준 패키지 다음부터 해당 수정 릴리스까지 고쳤다고 한 CVE입니다.
type listedPatch struct {
	*model.Patch
	ReleaseCVEs []string `json:"release_cves,omitempty"`
}

// 파일 단위 자동 수집 패치는 CVE를 연결하지 않고 등록됩니다(cves=[]).
func needsReleaseCVEs(p *model.Patch) bool {
	return p.Source == "debian" && p.Debian == nil && len(p.CVEs) == 0 &&
		p.FixedRelease != nil && debVersion.MatchString(p.FixedRelease.Version)
}

func (s *Server) listPatchesWithReleaseCVEs(ctx context.Context, kernel string, patches []*model.Patch) []listedPatch {
	out := make([]listedPatch, len(patches))
	for i, p := range patches {
		out[i] = listedPatch{Patch: p}
	}
	k, ok := model.DistributionTrack(kernel)
	series := debianCoverageSeries[k.Release]
	if !ok || k.Distro != "debian" || series == "" || !slices.ContainsFunc(patches, needsReleaseCVEs) {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, releaseCVEWait)
	defer cancel()
	feed, _ := s.debianCoverage.inventory(ctx, s.cfg.DataDir)
	if feed == nil {
		return out
	}
	base, err := feed.fixedAtVersion(series, k.Version)
	if err != nil {
		return out
	}
	byVersion := map[string][]string{}
	for i, p := range patches {
		if !needsReleaseCVEs(p) {
			continue
		}
		version := p.FixedRelease.Version
		ids, seen := byVersion[version]
		if !seen {
			target, err := feed.fixedAtVersion(series, version)
			if err != nil {
				continue
			}
			for _, row := range feed.Series[series] {
				if row.Status == "resolved" && target[row.Fixed] && !base[row.Fixed] {
					ids = append(ids, row.CVE)
				}
			}
			slices.Sort(ids)
			byVersion[version] = ids
		}
		out[i].ReleaseCVEs = ids
	}
	return out
}
