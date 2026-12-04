// 이 파일: 호스트 기본 정보와 보고 문자열의 처리 방식을 검증합니다.
package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

func TestFreeTextInRegistrationAndReport(t *testing.T) {
	a, root := newTestAgent(t)
	a.cfg.EnrollToken = "fixture"
	a.cfg.SignaturePath = filepath.Join(root, "signature")
	a.cfg.ProcDir = filepath.Join(root, "proc")
	writeTestFile(t, a.cfg.DistroReleasePath, "ID=ubuntu\nPRETTY_NAME=\"\t"+strings.Repeat("가", 43)+"\"\n")
	writeTestFile(t, a.cfg.SignaturePath, "Ubuntu\x00\r\n  6.8.0-85.85-generic\t6.8.12")
	writeTestFile(t, filepath.Join(a.cfg.ProcDir, "sys/kernel/version"), strings.Repeat("v", 255)+"끝")
	a.identityError = strings.Repeat("x", 508) + "\n\t가끝"

	const signature = "Ubuntu 6.8.0-85.85-generic 6.8.12"
	wantError := strings.Repeat("x", 508) + " 가"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Info   *model.AgentInfo
			Status *model.HostStatus
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		i := body.Info
		if i == nil || i.PrettyName != strings.Repeat("가", 42) || i.KernelSignature != signature ||
			i.KernelVersion != strings.Repeat("v", 255) || i.IdentityError != wantError {
			t.Errorf("bad %s metadata: %+v", r.URL.Path, i)
		}
		if r.URL.Path == "/api/agent/register" {
			json.NewEncoder(w).Encode(model.RegisterResponse{HostID: "test", HostToken: "token"})
			return
		}
		if st := body.Status; st == nil || st.IdentityError != wantError || st.KernelSignature != signature || st.Error != wantError {
			t.Errorf("inconsistent report status: %+v", st)
		}
		json.NewEncoder(w).Encode(model.ReportResponse{})
	}))
	defer server.Close()
	var err error
	a.c, err = client.New(server.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ensureRegistered(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.report(); err != nil {
		t.Fatal(err)
	}
}

func TestVirtualizationIsDetectedOnce(t *testing.T) {
	for _, tc := range []struct {
		name, output, code, want string
	}{
		{"guest", "kvm", "0", "kvm"}, {"physical", "none", "1", "none"},
		{"failed", "unexpected", "1", ""}, {"other-failure", "none", "2", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			calls := filepath.Join(dir, "calls")
			t.Setenv("VIRT_CALLS", calls)
			script := "#!/bin/sh\necho called >> \"$VIRT_CALLS\"\necho " + tc.output + "\nexit " + tc.code
			if err := os.WriteFile(filepath.Join(dir, "systemd-detect-virt"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			a := &Agent{}
			for n := 0; n < 2; n++ {
				if got := a.virtualization(); got != tc.want {
					t.Errorf("virt = %q, want %q", got, tc.want)
				}
			}
			data, err := os.ReadFile(calls)
			if err != nil || string(data) != "called\n" {
				t.Fatalf("unexpected detector calls: %q, %v", data, err)
			}
		})
	}
}
