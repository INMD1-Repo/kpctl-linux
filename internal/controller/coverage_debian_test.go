// 이 파일: Debian CVE 상태·근거·캐시와 공식 트래커 실데이터의 선택적 대조를 시험합니다.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kpctl/internal/model"
)

const debianFixture = `{
  "other": {"CVE-2026-9999": {}},
  "linux": {
    "CVE-2026-1001": {"releases": {"bookworm": {"status":"resolved","fixed_version":"0"}}},
    "CVE-2026-1002": {"releases": {"bookworm": {"status":"resolved","fixed_version":"6.1.192-3~deb12u1"}}},
    "CVE-2026-1003": {"releases": {"bookworm": {"status":"resolved","fixed_version":"6.1.192-3"}}},
    "CVE-2026-1004": {"releases": {"bookworm": {"status":"open","urgency":"low","nodsa":"Minor issue","nodsa_reason":"postponed"}}},
    "CVE-2026-1005": {"releases": {"bookworm": {"status":"undetermined"}, "trixie":{"status":"resolved","fixed_version":"6.12.115-1"}}},
    "CVE-2026-1006": {"releases": {"bookworm": {"status":"open","urgency":"unimportant"}}},
    "CVE-2026-1007": {"releases": {"bookworm": {"status":"resolved","fixed_version":"6.1.200-1"}}},
    "TEMP-1234": {"releases": {"bookworm":{"status":"open"}}}
  },
  "linux-tools": {"CVE-2026-8888": {}}
}`

var bookwormKernel = model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3~deb12u1", BuildID: strings.Repeat("a", 40)}

func coverageHost(t *testing.T, s *Server, k model.DistributionKernel) {
	t.Helper()
	if err := s.store.Update(func(st *State) error {
		st.Hosts["native"] = &model.Host{ID: "native", Status: model.HostStatus{Kernel: k.ABI, Distribution: &k}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

type debianCoverageResult struct {
	Series  string         `json:"series"`
	Base    string         `json:"base_version"`
	Source  string         `json:"source_url"`
	SHA256  string         `json:"source_sha256"`
	Fetched time.Time      `json:"fetched_at"`
	Stale   bool           `json:"source_stale"`
	Error   string         `json:"source_refresh_error"`
	Counts  map[string]int `json:"counts"`
	Total   int            `json:"total"`
	Offset  int            `json:"offset"`
	Rows    []coverageRow  `json:"rows"`
}

func getDebianCoverage(t *testing.T, s *Server, query string) debianCoverageResult {
	t.Helper()
	body := callAPI(t, s, "GET", "/api/coverage?host=native"+query, "", http.StatusOK)
	var result debianCoverageResult
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestDebianCoverage(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := bookwormKernel
	coverageHost(t, s, k)
	s.debianCoverage.client = &http.Client{Transport: kernelInputTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(debianFixture))}, nil
	})}
	fix := &model.FixedRelease{ABI: k.ABI, Version: "6.1.192-3", Revision: strings.Repeat("b", 40), SourceSHA256: strings.Repeat("c", 64), PackageSHA256: strings.Repeat("d", 64), Signer: "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"}
	if err := s.store.Update(func(st *State) error {
		st.Patches = append(st.Patches, &model.Patch{Source: "debian", Kernel: k.Track(), Commit: fix.Revision, FixedRelease: fix, State: model.PatchActive})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := getDebianCoverage(t, s, "&state=all")
	counts := map[string]int{"not_affected": 1, "base_fixed": 1, "update_available": 2, "open": 2, "undetermined": 1}
	if got.Series != "bookworm" || got.Base != k.Version || !strings.Contains(k.Track(), "_t") || !reflect.DeepEqual(got.Counts, counts) || got.Total != 7 || len(got.Rows) != 7 {
		t.Fatal(got)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(debianFixture)))
	if got.Source != debianFeedURL || got.SHA256 != sum || got.Fetched.IsZero() || got.Stale {
		t.Fatal(got)
	}
	want := []string{"update_available", "open", "undetermined", "open", "update_available", "base_fixed", "not_affected"}
	for i, row := range got.Rows {
		if row.Status != want[i] || row.TrackerURL != debianTracker+row.CVE || row.Priority != "unknown" || len(row.IncludedPatchIDs) != 0 {
			t.Fatal(row)
		}
		if (row.CandidateVersion != "") != (row.CVE == "CVE-2026-1003") {
			t.Fatal(row)
		}
	}
	open := got.Rows[3]
	if open.NoDSAReason != "postponed" || open.NoDSA != "Minor issue" || open.Urgency != "low" || open.TrackerStatus != "open" || got.Rows[6].Fixed != "" {
		t.Fatal(got.Rows)
	}
	if got := getDebianCoverage(t, s, ""); got.Total != 4 {
		t.Fatal(got)
	}
	if got := getDebianCoverage(t, s, "&state=open&q=cve-2026-1004&offset=15"); got.Total != 1 || got.Offset != 1 || len(got.Rows) != 0 || !reflect.DeepEqual(got.Counts, counts) {
		t.Fatal(got)
	}
	if err := s.store.Update(func(st *State) error {
		st.Patches[0].State = model.PatchDisabled
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := getDebianCoverage(t, s, "&q=1003"); len(got.Rows) != 1 || got.Rows[0].CandidateVersion != "" || got.Rows[0].Status != "update_available" {
		t.Fatal(got)
	}
	if err := s.store.Update(func(st *State) error {
		p := st.Patches[0]
		p.State, p.Debian = model.PatchActive, &model.DebianCommit{}
		p.FixedRelease.Version = "6.1.200-1"
		p.CVEs = []string{"CVE-2026-1007"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, row := range getDebianCoverage(t, s, "&state=all").Rows {
		if (row.CandidateVersion != "") != (row.CVE == "CVE-2026-1007") {
			t.Fatalf("commit hint leaked to unrelated CVE: %+v", row)
		}
	}
	k.Release, k.ABI, k.Version = "13", "6.12.118+deb13-amd64", "6.12.118-1"
	coverageHost(t, s, k)
	if got := getDebianCoverage(t, s, "&state=all"); got.Series != "trixie" || got.Total != 1 || got.Counts["base_fixed"] != 1 {
		t.Fatal(got)
	}
	k.BuildID = ""
	coverageHost(t, s, k)
	callAPI(t, s, "GET", "/api/coverage?host=native", "", http.StatusBadRequest)
	k.Distro = "rocky"
	coverageHost(t, s, k)
	if body := callAPI(t, s, "GET", "/api/coverage?host=native", "", http.StatusBadRequest); !strings.Contains(body, "이 배포판의 전체 CVE 인벤토리는 제공하지 않습니다") {
		t.Fatal(body)
	}
}

func TestDebianCoverageCache(t *testing.T) {
	dir := t.TempDir()
	var calls atomic.Int32
	cache := debianCoverageCache{client: &http.Client{Transport: kernelInputTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.String() != debianFeedURL {
			return nil, fmt.Errorf("unexpected URL %s", r.URL)
		}
		if _, ok := r.Context().Deadline(); !ok {
			return nil, fmt.Errorf("missing timeout")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(debianFixture))}, nil
	})}}
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := cache.inventory(context.Background(), dir); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	restart := debianCoverageCache{client: cache.client}
	feed, err := restart.inventory(context.Background(), dir)
	if err != nil || calls.Load() != 1 || len(feed.Series["bookworm"]) != 7 {
		t.Fatal(feed, err, calls.Load())
	}
	feed.FetchedAt = time.Now().Add(-73 * time.Hour)
	path := filepath.Join(dir, "coverage", "debian-linux.json.gz")
	if err := writeDebianCache(path, feed); err != nil {
		t.Fatal(err)
	}
	s := newAutoServer(t, AutoRollout{})
	coverageHost(t, s, bookwormKernel)
	s.cfg.DataDir = dir
	s.debianCoverage.client = &http.Client{Transport: kernelInputTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(debianFixture + "!"))}, nil
	})}
	for i := 0; i < 2; i++ {
		if got := getDebianCoverage(t, s, ""); !got.Stale || got.Error == "" || got.SHA256 != feed.SHA256 || got.Total != 4 {
			t.Fatal(got)
		}
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
	cold := newAutoServer(t, AutoRollout{})
	coverageHost(t, cold, bookwormKernel)
	cold.debianCoverage.client = s.debianCoverage.client
	callAPI(t, cold, "GET", "/api/coverage?host=native", "", http.StatusServiceUnavailable)
}

func TestDebianCoverageLive(t *testing.T) {
	if os.Getenv("KPCTL_TEST_DEBIAN_TRACKER") != "1" {
		t.Skip("set KPCTL_TEST_DEBIAN_TRACKER=1 to fetch the official tracker")
	}
	s := newAutoServer(t, AutoRollout{})
	k := bookwormKernel
	k.Version = "6.1.192-3"
	coverageHost(t, s, k)
	got := getDebianCoverage(t, s, "&state=open")
	if len(got.Rows) == 0 {
		t.Fatal(got.Counts)
	}
	row, _ := json.Marshal(got.Rows[0])
	t.Logf("%s %s fetched=%s sha256=%s counts=%v sample=%s", got.Series, got.Base, got.Fetched, got.SHA256, got.Counts, row)
}
