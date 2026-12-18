// 이 파일: 시험 빌드 기록 보고·조회와 보관 개수 제한 회귀 시험.
package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"kpctl/internal/model"
)

func TestTrialReportsAppearNewestFirstAndAreCapped(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	k := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3", BuildID: strings.Repeat("1", 40)}
	track := k.Track()
	post := func(body string, want int) {
		t.Helper()
		callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/trials", body, want)
	}

	post(`{"builder":"d13","title":"6.1.194-1 (arch/x86/events/amd/uncore.c)","release":"6.1.194-1",
		"paths":["arch/x86/events/amd/uncore.c"],"candidate_id":"r/1","result":"failed","error":"livepatch build failed\nuncore.c: error: x","seconds":812.5}`, http.StatusOK)
	post(`{"builder":"d13","title":"6.1.194-1 (net/core/dev.c)","release":"6.1.194-1","result":"passed","job_id":7,"error":"무시됨"}`, http.StatusOK)

	var got []model.TrialRecord
	if err := json.Unmarshal([]byte(callAPI(t, s, "GET", "/api/kernels/"+track+"/trials", "", http.StatusOK)), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Result != model.TrialPassed || got[0].JobID != 7 || got[0].Error != "" || got[1].Result != model.TrialFailed ||
		!strings.Contains(got[1].Error, "uncore.c: error") || got[1].Builder != "d13" || got[1].At.IsZero() {
		t.Fatalf("최신 것부터, 통과에는 오류 없이 와야 함: %+v", got)
	}

	for _, bad := range []string{`{"title":"x","result":"ok"}`, `{"title":" ","result":"failed"}`, `{"title":"x","result":"passed","seconds":-1}`, `not json`} {
		post(bad, http.StatusBadRequest)
	}
	callBuilderAPI(t, s, "POST", "/api/builder/kernels/bad..name/trials", `{"title":"x","result":"passed"}`, http.StatusBadRequest)
	// 관리자 토큰으로는 보고할 수 없고, 빌더 토큰으로는 조회할 수 없습니다.
	callAPI(t, s, "POST", "/api/builder/kernels/"+track+"/trials", `{"title":"x","result":"passed"}`, http.StatusUnauthorized)
	callBuilderAPI(t, s, "GET", "/api/kernels/"+track+"/trials", "", http.StatusUnauthorized)

	for i := 0; i < trialHistoryLimit+5; i++ {
		post(fmt.Sprintf(`{"title":"t%d","result":"failed","error":"%s"}`, i, strings.Repeat("e", 5000)), http.StatusOK)
	}
	s.store.View(func(st *State) {
		list := st.Trials[track]
		if len(list) != trialHistoryLimit || list[len(list)-1].Title != fmt.Sprintf("t%d", trialHistoryLimit+4) {
			t.Fatalf("최근 %d개만 남아야 함: %d개, 마지막 %q", trialHistoryLimit, len(list), list[len(list)-1].Title)
		}
		if n := len(list[0].Error); n > 2100 {
			t.Fatalf("오류 문구는 잘라서 보관해야 함: %d바이트", n)
		}
	})
	if body := callAPI(t, s, "GET", "/api/kernels/unknown-kernel/trials", "", http.StatusOK); strings.TrimSpace(body) != "[]" {
		t.Fatalf("기록이 없으면 빈 목록: %s", body)
	}
}

func TestCommitTrialIsHistoryOnly(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	track := bookwormKernel.Track()
	sha := strings.Repeat("1", 40)
	body := fmt.Sprintf(`{"result":"review","title":"fix","fix":"%s","commits":["%s"],"stage":"filter","channel":"review","comparison":true,"reason":"ambiguous","cves":["CVE-2026-1000"]}`, sha, sha)
	callBuilderAPI(t, s, "POST", "/api/builder/kernels/"+track+"/trials", body, 200)
	s.store.View(func(st *State) {
		row := st.Trials[track][0]
		if len(st.Jobs)+len(st.Patches) != 0 || !row.Comparison || row.Fix != sha || row.Reason != "ambiguous" {
			t.Fatal(row)
		}
	})
}
