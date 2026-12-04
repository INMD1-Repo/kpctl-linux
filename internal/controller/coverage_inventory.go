// 이 파일: 공식 CVE 목록을 읽고 Debian 버전 범위를 비교해 커널 기본 패키지의 영향을 판정합니다.
package controller

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

const vendorFeedURL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"

type vendorRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}
type vendorRelease struct {
	Ranges   []vendorRange `json:"ranges"`
	Versions []string      `json:"versions"`
}
type vendorCVE struct {
	ID       string                   `json:"id"`
	Priority string                   `json:"priority"`
	Releases map[string]vendorRelease `json:"releases"`
}
type vendorInventory struct {
	Schema      int         `json:"schema_version"`
	Source      string      `json:"source_url"`
	License     string      `json:"license"`
	SHA256      string      `json:"snapshot_sha256"`
	FetchedAt   time.Time   `json:"fetched_at"`
	Complete    bool        `json:"complete"`
	SourceCount int         `json:"source_cve_count"`
	KernelCount int         `json:"kernel_cve_count"`
	Records     []vendorCVE `json:"records"`
}
type baseFinding struct{ Status, Fixed string }
type coverageCache struct {
	mtime time.Time
	size  int64
	feed  vendorInventory
	bases map[string]map[string]baseFinding
}

var debVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+:~\-]*$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
var sha256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)

// epoch, revision, ~ 기호의 순서까지 반영하도록 dpkg에 버전 비교를 맡깁니다.
func debCompare(a, b string) (int, error) {
	if !debVersion.MatchString(a) || !debVersion.MatchString(b) {
		return 0, fmt.Errorf("invalid Debian version")
	}
	for i, op := range []string{"lt", "eq"} {
		err := exec.Command("dpkg", "--compare-versions", a, op, b).Run()
		if err == nil {
			return i - 1, nil
		}
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
			return 0, fmt.Errorf("dpkg version comparison failed: %w", err)
		}
	}
	return 1, nil
}

// 각 영향 구간을 확인하고 해석할 수 없는 이벤트가 하나라도 있으면 미확인으로 남깁니다.
func assessBase(base string, release vendorRelease, compare func(string, string) (int, error)) baseFinding {
	for _, v := range release.Versions {
		if v == base {
			return baseFinding{Status: "affected"}
		}
	}
	if len(release.Ranges) == 0 {
		return baseFinding{Status: "unknown"}
	}
	affected, fixedBefore := false, ""
	for _, r := range release.Ranges {
		if r.Type != "ECOSYSTEM" || len(r.Events) == 0 {
			return baseFinding{Status: "unknown"}
		}
		var interval coverageInterval
		for _, event := range r.Events {
			if len(event) != 1 {
				return baseFinding{Status: "unknown"}
			}
			for kind, version := range event {
				if !interval.applyEvent(base, kind, version, compare) {
					return baseFinding{Status: "unknown"}
				}
			}
		}
		if interval.affected || (interval.open && interval.inside) {
			affected = true
		}
		if interval.fixedBefore != "" {
			fixedBefore = interval.fixedBefore
		}
	}
	if affected {
		return baseFinding{Status: "affected"}
	}
	if fixedBefore != "" {
		return baseFinding{Status: "base_fixed", Fixed: fixedBefore}
	}
	return baseFinding{Status: "outside_range"}
}

type coverageInterval struct {
	open, inside, affected       bool
	lower, previous, fixedBefore string
}

// introduced로 연 구간을 fixed·last_affected·limit로 닫으며 경계의 포함 여부를 누적합니다.
func (interval *coverageInterval) applyEvent(base, kind, version string, compare func(string, string) (int, error)) bool {
	if kind == "introduced" {
		if interval.open {
			return false
		}
		interval.open = true
		if interval.previous != "" {
			if version == "0" {
				return false
			}
			c, err := compare(interval.previous, version)
			if err != nil || c > 0 {
				return false
			}
		}
		interval.lower = version
		if version == "0" {
			interval.inside = true
		} else {
			c, err := compare(base, version)
			if err != nil {
				return false
			}
			interval.inside = c >= 0
		}
		return true
	}
	if !interval.open || (kind != "fixed" && kind != "last_affected" && kind != "limit") {
		return false
	}
	if interval.lower != "0" {
		c, err := compare(interval.lower, version)
		if err != nil || c > 0 {
			return false
		}
	}
	c, err := compare(base, version)
	if err != nil {
		return false
	}
	if interval.inside && (c < 0 || (kind == "last_affected" && c == 0)) {
		interval.affected = true
	}
	if kind == "fixed" && c >= 0 {
		interval.fixedBefore = version
	}
	interval.open, interval.inside = false, false
	interval.previous = version
	return true
}

// 호출자가 coverageMu를 보유합니다. vendor.json이 교체되기까지는 목록과 버전 판정 결과를 재사용합니다.
func (s *Server) coverageBase(series, base string) (*coverageCache, map[string]baseFinding, error) {
	path := filepath.Join(s.cfg.DataDir, "coverage", "vendor.json")
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Size() > 64<<20 {
		return nil, nil, fmt.Errorf("oversized inventory")
	}
	if s.coverage == nil || !s.coverage.mtime.Equal(info.ModTime()) || s.coverage.size != info.Size() {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		var feed vendorInventory
		if err := json.Unmarshal(data, &feed); err != nil {
			return nil, nil, err
		}
		if feed.Schema != 1 || !feed.Complete || feed.Source != vendorFeedURL || !sha256Hex.MatchString(feed.SHA256) || feed.FetchedAt.IsZero() || feed.SourceCount < 1000 || feed.SourceCount < feed.KernelCount || feed.KernelCount != len(feed.Records) || feed.KernelCount < 100 {
			return nil, nil, fmt.Errorf("incomplete or invalid official inventory")
		}
		seen := map[string]bool{}
		for _, row := range feed.Records {
			if !cveID.MatchString(row.ID) || seen[row.ID] {
				return nil, nil, fmt.Errorf("invalid or duplicate CVE")
			}
			seen[row.ID] = true
		}
		s.coverage = &coverageCache{mtime: info.ModTime(), size: info.Size(), feed: feed, bases: map[string]map[string]baseFinding{}}
	}
	key := series + "/" + base
	if s.coverage.bases[key] == nil {
		memo := map[string]int{}
		compare := func(a, b string) (int, error) {
			key := a + "/" + b
			if c, ok := memo[key]; ok {
				return c, nil
			}
			c, err := debCompare(a, b)
			if err == nil {
				memo[key] = c
			}
			return c, err
		}
		rows := map[string]baseFinding{}
		for _, row := range s.coverage.feed.Records {
			result := baseFinding{Status: "unknown"}
			if release, ok := row.Releases[series]; ok {
				result = assessBase(base, release, compare)
			}
			rows[row.ID] = result
		}
		s.coverage.bases[key] = rows
	}
	return s.coverage, s.coverage.bases[key], nil
}
