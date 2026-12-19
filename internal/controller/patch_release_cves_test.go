// 이 파일: CVE 없이 등록된 Debian 파일 단위 패치에 트래커 릴리스 CVE를 붙이는지 시험합니다.
package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"kpctl/internal/model"
)

func TestListPatchesReleaseCVEs(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := bookwormKernel
	s.debianCoverage.client = &http.Client{Transport: kernelInputTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(debianFixture))}, nil
	})}
	fix := &model.FixedRelease{ABI: k.ABI, Version: "6.1.200-1", Revision: strings.Repeat("b", 40)}
	if err := s.store.Update(func(st *State) error {
		st.Patches = append(st.Patches,
			&model.Patch{ID: "p0001", Source: "debian", Kernel: k.Track(), Commit: fix.Revision, FixedRelease: fix, State: model.PatchActive},
			&model.Patch{ID: "p0002", Source: "debian", Kernel: k.Track(), Commit: fix.Revision, FixedRelease: fix, State: model.PatchActive,
				Debian: &model.DebianCommit{}, CVEs: []string{"CVE-2026-1007"}})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	body := callAPI(t, s, "GET", "/api/kernels/"+k.Track()+"/patches", "", http.StatusOK)
	var got []struct {
		ID          string   `json:"id"`
		CVEs        []string `json:"cves"`
		ReleaseCVEs []string `json:"release_cves"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || len(got) != 2 {
		t.Fatal(err, body)
	}
	// 기준 6.1.192-3~deb12u1 다음부터 6.1.200-1 까지 고친 CVE만, 영향 없음(0)과 기준에 포함된 것은 뺍니다.
	if want := []string{"CVE-2026-1003", "CVE-2026-1007"}; !reflect.DeepEqual(got[0].ReleaseCVEs, want) || len(got[0].CVEs) != 0 {
		t.Fatal(got[0])
	}
	// 커밋 단위로 CVE가 연결된 패치에는 릴리스 참고 목록을 붙이지 않습니다.
	if got[1].ReleaseCVEs != nil || !reflect.DeepEqual(got[1].CVEs, []string{"CVE-2026-1007"}) {
		t.Fatal(got[1])
	}
}
