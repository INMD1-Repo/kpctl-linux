// 이 파일: 실패한 패치 등록과 호스트 삭제·교체 후의 상태 정리를 시험합니다.
package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/model"
)

// 차단 커널로 createJob 이 거부되면 패치·ID·내용 파일이 남지 않아야 합니다.
func TestSubmitPatchRejectedLeavesNoGhost(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	const blocked = "6.1.0-30-amd64"
	if model.KernelBuildBlock(blocked) == "" {
		t.Fatalf("%s 가 차단 커널이어야 함", blocked)
	}
	body := `{"content":"--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a\n+b\n","title":"t"}`
	callAPI(t, s, "POST", "/api/kernels/"+blocked+"/patches", body, http.StatusConflict)
	s.store.View(func(st *State) {
		if st.NextPatchID != 0 || len(st.Patches) != 0 {
			t.Fatalf("고스트 패치 잔류: next=%d patches=%d", st.NextPatchID, len(st.Patches))
		}
	})
	if _, err := os.Stat(s.patchFile("p" + leftPad(1))); !os.IsNotExist(err) {
		t.Fatalf("커밋되지 않은 패치 파일 잔류: %v", err)
	}
	// 정상 커널 제출은 그대로 p0001 을 받습니다.
	if got := callAPI(t, s, "POST", "/api/kernels/"+testKernel+"/patches", body, http.StatusOK); !strings.Contains(got, `"p0001"`) && !strings.Contains(got, "p"+leftPad(1)) {
		t.Fatalf("첫 정상 패치 ID 가 아님: %s", got)
	}
}

func TestRegisterReplacesHostAndDropsMOKRequest(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	s.cfg.EnrollTokens = []EnrollToken{{Name: "e", Token: "enroll-e-0123456789", Ring: 2, RebootPolicy: model.RebootDrain}}
	register := func(body string) int {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/agent/register", strings.NewReader(body)))
		return rec.Code
	}
	ok := `{"enroll_token":"enroll-e-0123456789","hostname":"cpu-01","kernel":"` + testKernel + `"}`
	if code := register(ok); code != http.StatusOK {
		t.Fatalf("등록 = %d", code)
	}
	var oldID string
	if err := s.store.Update(func(st *State) error {
		for id := range st.Hosts {
			oldID = id
		}
		st.MOKRequests = map[string]*MOKEnrollment{oldID: {Password: "SECRET"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code := register(ok); code != http.StatusOK {
		t.Fatalf("재등록 = %d", code)
	}
	s.store.View(func(st *State) {
		if len(st.Hosts) != 1 || st.Hosts[oldID] != nil || st.MOKRequests[oldID] != nil {
			t.Fatalf("옛 호스트/MOK 비밀번호 잔류: hosts=%d mok=%v", len(st.Hosts), st.MOKRequests)
		}
	})
	huge := `{"enroll_token":"enroll-e-0123456789","hostname":"` + strings.Repeat("a", maxSmallBody) + `"}`
	if code := register(huge); code != http.StatusBadRequest {
		t.Fatalf("64KB 초과 등록 본문 = %d, want 400", code)
	}
}

func TestHostDeleteDropsMOKRequest(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	addHost(t, s, "a", 1)
	var id string
	if err := s.store.Update(func(st *State) error {
		for hid := range st.Hosts {
			id = hid
		}
		st.MOKRequests = map[string]*MOKEnrollment{id: {Password: "SECRET"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	callAPI(t, s, "DELETE", "/api/hosts/"+id, "", http.StatusOK)
	s.store.View(func(st *State) {
		if st.MOKRequests[id] != nil {
			t.Fatal("삭제된 호스트의 MOK 비밀번호 잔류")
		}
	})
}

// 호스트명은 audit.log 줄·스케줄러 인자에 들어가므로 안전한 문자만 받습니다.
func TestRegisterRejectsUnsafeHostname(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	s.cfg.EnrollTokens = []EnrollToken{{Name: "e", Token: "enroll-e-0123456789", Ring: 2, RebootPolicy: model.RebootDrain}}
	register := func(hostname string) int {
		body, _ := json.Marshal(map[string]string{"enroll_token": "enroll-e-0123456789", "hostname": hostname, "kernel": testKernel})
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("POST", "/api/agent/register", bytes.NewReader(body)))
		return rec.Code
	}
	for _, bad := range []string{
		"cpu-01\n2026-11-29 admin 승인", "cpu\r01", "cpu 01", "cpu\t01", "cpu\x0001", "cpu\x1b[31m",
		"-oProxyCommand=x", "--help", ".hidden", "호스트", "cpu;rm", "cpu/../x",
		strings.Repeat("a", maxHostnameLen+1),
	} {
		if code := register(bad); code != http.StatusBadRequest {
			t.Errorf("hostname %q = %d, want 400", bad, code)
		}
	}
	s.store.View(func(st *State) {
		if len(st.Hosts) != 0 {
			t.Fatalf("unsafe hostname registered: %d hosts", len(st.Hosts))
		}
	})
	for _, good := range []string{"cpu-01", "gpu_02.rack-3.example.com", "  node7  ", strings.Repeat("a", maxHostnameLen)} {
		if code := register(good); code != http.StatusOK {
			t.Errorf("hostname %q = %d, want 200", good, code)
		}
	}
	audit, _ := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log"))
	if strings.Contains(string(audit), "admin 승인") {
		t.Fatalf("audit log injected:\n%s", audit)
	}
}
